"""Native Wi-Fi monitoring, replay and passive evidence inspection."""

import json
import sys
import time
from html import escape
from datetime import datetime
from http.client import HTTPException
from pathlib import Path

from PySide6.QtCore import QEvent, QSignalBlocker, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QPlainTextEdit,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)
from shiboken6 import isValid

from backend.app.core.wireless import ENABLE_AP_REVIEW

from .api import ApiError
from .design import (
    Bar,
    Card,
    ContentTab,
    DataTable,
    Details,
    PacketRateChart,
    button,
    combo,
    field,
    text,
    wrap_long_words,
)
from .inspection import label
from .sample_view import inspect
from .network import constrained
from .presentation import (
    CLASSES,
    MODES,
    cell,
    number,
)
from .qt_base import Page, TableEditor, choose_file, dialog_footer, confirm, disclosure, page_buttons, row, select_value, size_dialog, update_pager

COLUMNS = {
    "frames": [
        ("source_row", "Dòng / khung"),
        ("category_name", "Loại"),
        ("subtype", "Subtype"),
        ("time", "UTC"),
        ("source", "Nguồn"),
        ("bssid", "BSSID"),
        ("ssid", "SSID"),
        ("channel", "Kênh"),
        ("rssi", "RSSI dBm"),
        ("predicted_label", "AI"),
    ],
    "aps": [
        ("ssid", "SSID"),
        ("bssid", "BSSID"),
        ("channel", "Kênh"),
        ("frequency", "MHz"),
        ("rssi", "dBm gần nhất"),
        ("security", "Bảo mật công bố"),
        ("count", "Khung công bố"),
        ("bss_count", "Khung BSSID"),
        ("bss_abnormal", "Bất thường / BSSID"),
        ("first", "Đầu · UTC"),
        ("last", "Cuối · UTC"),
    ],
    "devices": [
        ("mac", "MAC quan sát"),
        ("count", "Số khung"),
        ("abnormal", "AI bất thường"),
        ("first", "Đầu · UTC"),
        ("last", "Cuối · UTC"),
    ],
    "rules": [
        ("id", "ID"),
        ("severity", "Ưu tiên"),
        ("reason", "Quy tắc"),
        ("bssid", "BSSID"),
        ("count", "Khung"),
        ("first", "Đầu · UTC"),
        ("verification", "Xác minh"),
    ],
}
CHARTS = [
    ("Loại khung · số khung", "types"),
    ("Kênh · số khung", "channels"),
    ("RSSI trung bình · dBm theo giây UTC", "rssi"),
    ("Lưu lượng · khung / giây UTC", "frames"),
    ("Nhãn AI · số mẫu", "labels"),
    ("Cảnh báo AI · số tạo / giây UTC", "alerts"),
]


def stream_line(mode, state):
    """Trạng thái theo phiên. Số gói có thể lớn hơn số mẫu Wi-Fi."""
    status = {
        "replaying": "Đang phát lại", "verifying_network": "Đang xác minh TCP/IP",
        "verifying_80211": "Đang xác minh 802.11", "blocked": "Chưa thể bắt đầu",
    }.get(state.get("status"), cell("status", state.get("status")))
    parts = [MODES[mode], status]
    if state.get("session_id"):
        parts.append(state["session_id"][:8])
    if state.get("status") == "idle":
        return " · ".join(parts)
    summary = state.get("summary") or {}
    elapsed = summary.get("elapsed_seconds")
    if state.get("active") and state.get("started_at"):
        try:
            elapsed = time.time() - datetime.fromisoformat(state["started_at"]).timestamp()
        except (ValueError, TypeError, OSError, OverflowError):
            pass
    if elapsed is not None and elapsed >= 0:
        parts.append(f"{int(elapsed)//60:02d}:{int(elapsed)%60:02d}")
    count = summary.get("samples", state.get("processed_samples"))
    parts.append(f"{number(count)} gói đã xử lý")
    counts = state.get("class_counts") or {}
    predicted = summary.get("predicted_samples")
    if predicted is None and all(isinstance(counts.get(k), int) for k in CLASSES):
        predicted = sum(counts[k] for k in CLASSES)
    method = summary.get("analysis_mode") or (state.get("options") or {}).get("analysis_mode")
    if method == "network":
        parts.append("TCP/IP")
    elif predicted is not None:
        parts.append(f"{number(predicted)} mẫu Wi-Fi đã phân loại")
    if state.get("active") and not count:
        parts.append("Đang chờ dữ liệu")
    if state.get("packet_rate") is not None:
        parts.append(f"{state['packet_rate']:.2f} gói/s")
    return " · ".join(parts)


def readable(table):
    header = table.table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    for i, (key, _) in enumerate(table.model.columns):
        table.table.setColumnWidth(
            i,
            245
            if key in ("first", "last", "time", "reason", "security")
            else 160
            if key in ("ssid", "mac", "source", "bssid", "id")
            else 118,
        )


class WirelessDialog(QDialog):
    def __init__(self, page, job):
        super().__init__(page)
        self.page, self.job = page, job
        self.colors = page.app.colors
        self.offset = 0
        self.profiles = []
        self.setWindowTitle("Wi-Fi · " + job["filename"] + " · " + job["mode"].upper())
        size_dialog(self, 970, 705)
        layout = QVBoxLayout(self)
        self.state = text("Đang đọc bằng chứng…", "section", True)
        layout.addWidget(self.state)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)
        browse = QWidget()
        self.tabs.addTab(browse, "Khung và thiết bị")
        box = QVBoxLayout(browse)
        sections = [("Khung 802.11", "frames"), ("Điểm truy cập", "aps"), ("Địa chỉ thiết bị", "devices")]
        if ENABLE_AP_REVIEW:
            sections.append(("Cảnh báo quy tắc", "rules"))
        self.section = combo(sections)
        self.kind = combo([("Mọi loại", None)] + [(k, k) for k in ("Management", "Control", "Data")])
        self.query = QLineEdit()
        self.query.setMaxLength(96)
        self.query.setPlaceholderText("Tìm toàn bộ khung theo trường, giá trị, MAC…")
        self.query.returnPressed.connect(self.refresh)
        box.addLayout(row(self.section, self.kind, self.query, button("Xem", self.refresh, "filter")))
        self.tables = {}
        for _, key in sections:
            table = DataTable(
                COLUMNS[key], empty="Không có dữ liệu phù hợp trong phần đã lưu.",
                height=220, color_by="predicted_label" if key == "frames" else None,
            )
            readable(table)
            box.addWidget(table)
            self.tables[key] = table
            table.setVisible(key == "frames")
        self.tables["frames"].table.doubleClicked.connect(self.open_frame)
        if ENABLE_AP_REVIEW:
            self.tables["rules"].selected.connect(self.rule_detail)
            self.detail = QPlainTextEdit()
            self.detail.setReadOnly(True)
            self.detail.setMaximumHeight(116)
            self.detail.hide()
            box.addWidget(self.detail)
        self.open_button = button("Mở khung và XAI", self.open_frame, "model")
        actions = row(self.open_button)
        actions.addStretch()
        self.prev, self.next = page_buttons(actions, lambda step: self.load(self.offset + step * 100))
        box.addLayout(actions)
        self.section.setToolTip(
            "AP được nhóm theo Beacon/Probe Response có ESS. Các dòng cùng BSSID dùng chung tổng. "
            "Số địa chỉ MAC không phản ánh số máy kết nối. Kênh ưu tiên DS, sau đó kênh vô tuyến."
        )
        graphs = QWidget()
        chart_box = QVBoxLayout(graphs)
        self.chart_kind = combo(CHARTS)
        chart_box.addWidget(self.chart_kind)
        self.plot = DataTable(
            [("bucket", "Nhóm / thời gian UTC"), ("amount", "Giá trị"), ("bar", "−     0     +")],
            empty="Không có số đo cho biểu đồ này.",
            height=310,
        )
        self.plot.table.setItemDelegateForColumn(2, Bar(self.plot.table))
        chart_box.addWidget(self.plot)
        self.chart_kind.setToolTip(
            "Tối đa 120 giây có quan sát. Cảnh báo AI tính theo giờ tạo phiên. "
            "Các biểu đồ khác dùng khung đã lưu, không áp dụng bộ lọc bảng."
        )
        self.charts = {}
        self.chart_kind.currentIndexChanged.connect(self.render_chart)
        self.tabs.addTab(graphs, "Biểu đồ")
        if ENABLE_AP_REVIEW:
            self.build_inventory()
            self.page.request(
                "inventory", lambda: page.app.api.get("/api/wireless/approved"), self.loaded_profiles
            )
        layout.addWidget(dialog_footer(self))
        self.section.currentIndexChanged.connect(self.refresh)
        self.refresh()

    def refresh(self):
        key = self.section.currentData()
        for name, table in self.tables.items():
            table.setVisible(name == key)
        if ENABLE_AP_REVIEW:
            self.detail.setVisible(key == "rules")
            self.detail.clear()
        for widget in (self.query, self.kind, self.open_button):
            widget.setVisible(key == "frames")
        self.load(0)

    def load(self, offset):
        key = self.section.currentData()
        args = dict(section=key, offset=max(0, offset))
        if key == "frames":
            args.update(kind=self.kind.currentData(), q=self.query.text())
        self.wanted = args
        self.state.setText("Đang tổng hợp bằng chứng…")
        self.prev.setEnabled(False)
        self.next.setEnabled(False)
        self.tables[key].set([])

        def failed(exc):
            if isValid(self):
                self.state.setText(str(exc))

        def received(data):
            if not isValid(self):
                return
            if self.wanted != args:
                self.load(self.wanted["offset"])
                return
            self.offset = data["offset"]
            self.state.setText(
                f"{data['observed']} / {self.job['summary']['samples']} mẫu có thông tin khung · "
                f"{data['ap_count']} cấu hình điểm phát · {data['device_count']} địa chỉ MAC"
                if data["observed"]
                else "Không có thông tin khung trong bộ nhớ. Hãy thử phân tích lại bản ghi gốc."
            )
            self.tables[key].set(data["items"])
            update_pager(self.prev, self.next, self.offset, 100, data["total"])
            self.charts = data["charts"]
            self.render_chart()

        self.page.app.work(
            "wireless-" + str(id(self)),
            lambda: self.page.app.api.get("/api/analysis/jobs/" + self.job["id"] + "/wireless", **args),
            received,
            failed,
        )

    def render_chart(self):
        series = self.charts.get(self.chart_kind.currentData(), {})
        peak = max(map(abs, series.values()), default=1) or 1
        self.plot.set([dict(bucket=k, amount=round(v, 3), bar=v / peak) for k, v in series.items()])

    def open_frame(self):
        current = self.tables["frames"].current
        inspect(self.page, dict(current() or {}, job_id=self.job["id"]), owner=self, current=current)

    def rule_detail(self, r):
        obs = r["evidence"]
        self.detail.setPlainText(
            f"{r['origin']} · {r['rule']} · {r['reason']} · dự kiến {r['expected']}\n"
            f"Khung/dòng {r['source_row']} · {obs['ssid']} · {obs['bssid']} · kênh {obs['channel'] or '—'} · "
            f"{obs['security'] or '—'} · {r['first'] or 'thiếu thời gian'} → {r['last'] or '—'}\n{r['recommendation']}"
        )

    def build_inventory(self):
        panel = QWidget()
        self.tabs.addTab(panel, "AP đã duyệt")
        box = QVBoxLayout(panel)
        self.inventory = DataTable(
            [
                ("ssid", "SSID"),
                ("bssid", "BSSID"),
                ("channels", "Kênh"),
                ("security", "Bảo mật"),
                ("description", "Mô tả"),
            ],
            height=150,
        )
        box.addWidget(self.inventory)
        self.inventory.selected.connect(self.edit)
        form = QFormLayout()
        self.fields = {}
        for key, name, hint in [
            ("ssid", "SSID", "Giữ nguyên hoa, thường và dấu cách"),
            ("bssid", "BSSID", "Địa chỉ MAC có dấu hai chấm"),
            ("channels", "Kênh cho phép", "Tùy chọn, phân tách bằng dấu phẩy"),
            ("security", "Bảo mật dự kiến", "Ví dụ Privacy=1 RSN=1 AKM=2 MFPR=1"),
            ("description", "Mô tả", "Vị trí hoặc mã tài sản"),
        ]:
            entry = QLineEdit()
            entry.setPlaceholderText(hint)
            self.fields[key] = entry
            form.addRow(name, entry)
        box.addLayout(form)
        self.fields["security"].setToolTip(
            "AKM 2 là PSK, 8 là SAE. MFPC và MFPR là khả năng và yêu cầu PMF. "
            "Phân tách nhiều giá trị bằng dấu phẩy. Thiếu trường không kích hoạt quy tắc."
        )
        self.save = button("Lưu theo SSID và BSSID", self.store_profile, "check", "primary")
        self.save.setToolTip("Danh sách dùng chung cho các phiên trên máy.")
        add = button("Nhập mới", lambda: self.edit({}))
        self.editor = TableEditor(self.inventory, self.remove_profile, key=self.profile_key,
                                  normal_controls=(add, self.save))
        self.save.setEnabled(False)
        actions = row(add, self.save, self.editor)
        actions.addStretch()
        box.addLayout(actions)

    @staticmethod
    def profile_key(item):
        return item["ssid"], item["bssid"]

    def edit(self, item):
        for k, entry in self.fields.items():
            value = item.get(k, "")
            entry.setText(",".join(map(str, value)) if isinstance(value, list) else value)

    def loaded_profiles(self, data):
        if not isValid(self):
            return
        self.profiles = data["items"]
        self.inventory.set(self.profiles)
        self.save.setEnabled(True)
        self.editor.edit.setEnabled(bool(self.profiles))

    def store_profile(self):
        data = {k: v.text() for k, v in self.fields.items()}
        data["bssid"] = data["bssid"].lower()
        try:
            data["channels"] = [int(x) for x in data["channels"].split(",") if x.strip()]
        except ValueError:
            self.state.setText("Kênh phải là số nguyên.")
            return
        others = [p for p in self.profiles if (p["ssid"], p["bssid"]) != (data["ssid"], data["bssid"])]
        self.persist(others + [data])

    def remove_profile(self, keys):
        remaining = [p for p in self.profiles if keys is not None and self.profile_key(p) not in keys]
        count = len(self.profiles) - len(remaining)
        scope = "tất cả" if keys is None else "các mục đã chọn"
        if count and confirm(self, "Xóa hồ sơ AP", f"Xóa {scope} ({count} hồ sơ AP)?", True):
            self.persist(remaining)

    def persist(self, items):
        self.editor.set_busy(True)

        def failed(exc):
            if isValid(self):
                self.editor.set_busy(False)
                self.state.setText(str(exc))

        def saved(data):
            if not isValid(self):
                return
            self.editor.set_busy(False)
            self.editor.set_editing(False)
            self.loaded_profiles(data)
            self.refresh()

        if not self.page.app.work(
            "save-aps",
            lambda: self.page.app.api.request("PUT", "/api/wireless/approved", {"items": items}),
            saved,
            failed,
        ):
            failed("Không thể lưu danh sách điểm truy cập.")


class NetworkPicker(QComboBox):
    """Scrolling the page or browsing the popup must never commit another BSSID."""

    def __init__(self):
        super().__init__()
        self.setMinimumWidth(110)
        self.addItem("Chưa đọc mạng", None)
        self.setFocusPolicy(Qt.FocusPolicy.ClickFocus)
        self.view().installEventFilter(self)

    def wheelEvent(self, event):
        event.ignore()  # Let the surrounding scroll area handle the wheel.

    def keyPressEvent(self, event):
        event.ignore()

    def eventFilter(self, watched, event):
        # Qt can accept the highlighted row during ShortcutOverride, before KeyPress.
        if (
            event.type() in (QEvent.Type.ShortcutOverride, QEvent.Type.KeyPress)
            and event.key() != Qt.Key.Key_Escape
        ):
            event.accept()
            return True
        return super().eventFilter(watched, event)


class MonitorDetailsCard(QWidget):
    """Keep the summary and its disclosure beside the scrollable evidence."""

    def __init__(self, initial, action, placeholder):
        super().__init__()
        columns = QHBoxLayout(self)
        columns.setContentsMargins(0, 0, 0, 0)
        columns.setSpacing(16)
        left = QVBoxLayout()
        left.setSpacing(4)
        self.summary = text(initial, "muted", True)
        self.summary.setTextFormat(Qt.TextFormat.PlainText)
        self.summary.setVisible(bool(initial))
        left.addWidget(self.summary)
        self.body = Details(100)
        self.body.setMinimumWidth(0)
        self.body.setPlaceholderText(placeholder)
        self.body.setAccessibleName(action)
        left.addWidget(disclosure(action, self.body), 0, Qt.AlignmentFlag.AlignLeft)
        left.addStretch()
        columns.addLayout(left, 2)
        columns.addWidget(self.body, 3)

    def minimumSizeHint(self):
        size = super().minimumSizeHint()
        size.setHeight(self.heightForWidth(self.width()))
        return size

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if event.size().width() != event.oldSize().width():
            self.updateGeometry()


class LiveFrameTable(DataTable):
    def __init__(self):
        super().__init__(
            [
                ("source_row", "#"),
                ("clock", "Giờ máy"),
                ("src", "Nguồn"),
                ("dst", "Đích"),
                ("kind", "Loại"),
                ("size", "Byte"),
                ("signal", "dBm"),
                ("predicted_label", "AI"),
            ],
            "Chưa có khung LIVE.",
            0,
            color_by="predicted_label",
        )
        self.search.setPlaceholderText("Tìm địa chỉ MAC, loại khung hoặc nhãn AI…")
        self.table.setObjectName("liveFrames")
        self.table.setWordWrap(False)
        self.table.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        self.table.setShowGrid(True)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.table.horizontalScrollBar().setToolTip("Cuộn ngang để xem các cột còn lại nếu bảng hẹp.")
        header = self.table.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setMinimumSectionSize(45)
        header.setStretchLastSection(True)
        header.setToolTip("Bấm để sắp xếp, kéo để đổi độ rộng cột.")
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerItem)
        self.table.viewport().installEventFilter(self)
        self.table.horizontalScrollBar().rangeChanged.connect(self.fit_rows)
        self.proxy.rowsInserted.connect(self.fit_rows)
        self.proxy.rowsRemoved.connect(self.fit_rows)
        self.table.clicked.connect(self.open_frame)
        self.fit_rows()

    def fit_rows(self, *_):
        count = self.proxy.rowCount()
        self.stack.setCurrentIndex(0 if count else 1)
        if not count:
            self.empty_label.setText("Không có khung phù hợp." if self.model.rows else "Chưa có khung LIVE.")
            self.stack.setFixedHeight(100)
            return
        row_height = max(30, self.table.fontMetrics().height() + 12)
        self.table.verticalHeader().setDefaultSectionSize(row_height)
        height = self.table.horizontalHeader().sizeHint().height() + 2 * self.table.frameWidth()
        bar = self.table.horizontalScrollBar()
        if bar.maximum() > 0:
            height += bar.sizeHint().height()
        self.stack.setFixedHeight(height + min(count, 20) * row_height)

    def set(self, rows):
        changed = super().set(rows)
        if changed:
            self.fit_rows()
        return changed

    def eventFilter(self, watched, event):
        if event.type() in (QEvent.Type.Resize, QEvent.Type.FontChange, QEvent.Type.Show):
            self.fit_rows()
            if event.type() != QEvent.Type.Resize or event.oldSize().width() != watched.width():
                self.fit_columns(watched.width(), self.table.fontMetrics())
        return super().eventFilter(watched, event)

    def open_frame(self, index):
        source = self.proxy.mapToSource(index)
        if not source.isValid():
            return
        frame = self.model.rows[source.row()]
        dialog = QDialog(self)
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        session = frame.get("job_id") or ""
        dialog.setWindowTitle(f"Khung Live #{frame['source_row']}" + (f" · Phiên {session[:8]}" if session else ""))
        size_dialog(dialog, 620, 460)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.addWidget(text(dialog.windowTitle(), "section"))
        content = QPlainTextEdit()
        content.setReadOnly(True)
        content.setPlainText(json.dumps(frame, ensure_ascii=False, indent=2, default=str))
        layout.addWidget(content, 1)
        layout.addWidget(dialog_footer(dialog))
        dialog.open()

    def fit_columns(self, viewport_width, metrics):
        # Keep the column proportions stable as new batches of frames arrive.
        mac = "dd:dd:dd:dd:dd:dd"
        samples = ("99.999", "00:00:00.000", mac, mac, "Management", "65535", "-128")
        widths = [max(56, metrics.horizontalAdvance(value) + 18) for value in samples]
        widths.append(max(metrics.horizontalAdvance(name) for name in CLASSES.values()) + 34)
        # Shorten the middle of long MACs before resorting to horizontal scrolling.
        deficit = sum(widths) - viewport_width
        if deficit > 0:
            shrink = (deficit + 1) // 2
            compact = max(metrics.horizontalAdvance("dd:…:dd") + 18, widths[2] - shrink)
            widths[2:4] = [compact, compact]
        total = sum(widths)
        available = max(total, viewport_width)
        # Round column boundaries so that all pixels are accounted for.
        position = previous = 0
        for column, width in enumerate(widths):
            position += width
            boundary = round(available * position / total)
            self.table.setColumnWidth(column, boundary - previous)
            previous = boundary


class Monitoring(Page):
    def __init__(self, app):
        super().__init__(
            app,
            "live",
            "Giám sát mạng",
            "Chọn USB Wi-Fi và mạng được phép giám sát, rồi chuyển USB sang Monitor. Nếu USB đã ở Monitor, có thể nhập BSSID thủ công.",
        )
        self.interfaces = {}
        self.sources = []
        self.pending_source = None
        self.states = {}
        self.radios = {}
        self.network_message = ""
        self.mode_changing = False
        self.interface_lost = False
        self.last_update = None
        self.disconnected = False
        self.box.setSpacing(12)
        self.current_status = text("Đang đọc trạng thái phiên…", "muted", True)
        self.live_stop = button("Dừng giám sát", lambda: self.stop("live"), "stop", "stop")
        self.replay_stop = button("Dừng phát lại", lambda: self.stop("replay"), "stop", "stop")
        for control in (self.live_stop, self.replay_stop):
            control.setMinimumHeight(44)
            control.hide()
            control.setEnabled(False)
        live_bar = row(self.current_status, self.live_stop, self.replay_stop)
        live_bar.setStretch(0, 1)
        live_bar.setContentsMargins(20, 8, 20, 0)
        self.session_bar = QWidget(self)
        self.session_bar.setLayout(live_bar)
        self.session_bar.installEventFilter(self)
        self.tabs = QTabWidget()
        self.box.addWidget(self.tabs)
        self.tabs.setDocumentMode(True)
        self.tabs.tabBar().setDrawBase(False)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.addTab(self.live_tab(), "Thu trực tiếp (Live)")
        self.tabs.addTab(self.replay_tab(), "Phát lại (Replay)")
        self.add_session_status()
        self.finish()

    def pin_controls(self):
        # Keep Stop outside the scrolling form, including when viewing the last frames.
        bar = self.session_bar
        height = max(bar.minimumSizeHint().height(), bar.heightForWidth(self.width()))
        if self.viewportMargins().top() != height:
            self.setViewportMargins(0, height, 0, 0)
        bar.setGeometry(0, 0, self.width(), height)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "session_bar"):
            self.pin_controls()

    def eventFilter(self, watched, event):
        if event.type() == QEvent.Type.LayoutRequest and watched is getattr(self, "session_bar", None):
            self.pin_controls()
        return super().eventFilter(watched, event)

    def live_tab(self):
        live = ContentTab()
        capture = Card()
        capture.box.setSpacing(8)
        self.read_button = button("Đọc mạng và thiết bị", self.discover, "refresh")
        self.mode_label = text("Chọn USB Wi-Fi", "muted", True)
        self.mode_label.setTextFormat(Qt.TextFormat.PlainText)
        self.mode_button = button("Chuyển sang Monitor", lambda: self.switch_mode(), "live")
        self.mode_button.setEnabled(False)
        self.mode_button.setVisible(sys.platform == "linux")
        self.mode_label.setVisible(sys.platform == "linux")
        tools = row(self.read_button)
        tools.addStretch()
        tools.addWidget(self.mode_label)
        tools.addWidget(self.mode_button)
        capture.box.addLayout(tools)
        self.network = constrained(NetworkPicker())
        self.interface = constrained(combo([]))
        self.interface.setAccessibleName("Thiết bị thu trực tiếp")
        self.bssid = QLineEdit()
        self.bssid.setPlaceholderText("aa:bb:cc:dd:ee:ff")
        self.frequency = QLineEdit()
        self.frequency.setPlaceholderText("Tùy chọn")
        self.network.setToolTip("Bấm vào một dòng để chọn Wi-Fi. Cuộn chuột sẽ giữ nguyên lựa chọn.")
        # Device/network inputs stay on the left; the read-only support state and
        # warnings sit beside them so the form does not grow into a long column.
        self.wifi_fields = QWidget()
        columns = QGridLayout(self.wifi_fields)
        columns.setContentsMargins(0, 0, 0, 0)
        columns.setHorizontalSpacing(20)
        columns.setVerticalSpacing(8)
        columns.setColumnStretch(0, 3)
        columns.setColumnStretch(1, 2)
        field(columns, "Thiết bị thu", self.interface)
        field(columns, "Mạng Wi-Fi", self.network)
        field(columns, "BSSID", self.bssid)
        field(columns, "Tần số đối chiếu (MHz)", self.frequency)
        self.support_state = text("Chọn thiết bị để xem khả năng thu.", "muted", True)
        self.support_state.setTextFormat(Qt.TextFormat.PlainText)
        self.support_warnings = text("", "warn", True)
        self.support_warnings.setTextFormat(Qt.TextFormat.PlainText)
        self.support_warnings.hide()
        right = QVBoxLayout()
        right.setSpacing(6)
        right.addWidget(self.support_state)
        right.addWidget(self.support_warnings)
        right.addStretch()
        columns.addLayout(right, 0, 2, 4, 1)
        capture.box.addWidget(self.wifi_fields)
        self.network_note = text("", "muted", True)
        self.network_note.setTextFormat(Qt.TextFormat.PlainText)
        self.network_note.hide()
        capture.box.addWidget(self.network_note)
        diagnostics = MonitorDetailsCard("", "Chẩn đoán thiết bị", "Chưa có dữ liệu thiết bị.")
        self.diagnostic = diagnostics.summary
        self.hardware = diagnostics.body
        self.hardware.setPlainText(
            "Thu liên tục đến khi bạn bấm Dừng giám sát. USB ở Monitor tự phân tích TCP/IP và DNS "
            "khi đọc được dữ liệu bên trong khung Wi-Fi.")
        capture.box.addWidget(diagnostics)
        self.record = QCheckBox("Lưu PCAP để phát lại")
        self.record.setToolTip("Khi tệp đầy, giám sát vẫn tiếp tục và bản ghi dừng ghi thêm.")
        capture.box.addWidget(text("Tùy chọn ghi", "section"))
        capture.box.addWidget(self.record)
        self.authorized = QCheckBox("Tôi được phép giám sát thụ động mạng đã chọn")
        self.ack = QCheckBox("Tôi hiểu card có thể mất kết nối và cần khôi phục sau khi dừng")
        capture.box.addWidget(self.authorized)
        capture.box.addWidget(self.ack)
        self.bssid.textChanged.connect(lambda: self.authorized.setChecked(False))
        self.interface.currentIndexChanged.connect(self.probe)
        self.bssid.textEdited.connect(self.manual_network)
        self.network.currentIndexChanged.connect(self.network_changed)
        self.live_start = button("Bắt đầu giám sát", self.start_live, "play", "primary")
        self.live_start.setEnabled(False)
        capture.box.addWidget(self.live_start, 0, Qt.AlignmentFlag.AlignLeft)
        self.live_error = text("", "muted", True)
        self.live_error.setTextFormat(Qt.TextFormat.PlainText)
        self.live_error.hide()
        capture.box.addWidget(self.live_error)
        live.box.addWidget(capture)
        self.live_setup = capture
        self.frame_session = None
        self.last_frames = []
        self.freeze_frames = QCheckBox("Tạm dừng hiển thị (vẫn thu gói tin)")
        self.network_view = button("Xem gói, luồng và DNS", self.open_network, "network")
        self.network_view.hide()
        live.box.addWidget(self.network_view, 0, Qt.AlignmentFlag.AlignLeft)
        frames = self.wifi_frames = Card()
        frames.hide()
        heading = row(text("Khung thu trực tiếp (Live)", "section"))
        heading.addStretch()
        heading.addWidget(self.freeze_frames)
        frames.box.addLayout(heading)
        self.frame_table = LiveFrameTable()
        frames.box.addWidget(self.frame_table)
        live.box.addWidget(frames)
        return live

    def open_network(self, mode="live"):
        key = (self.states.get(mode) or {}).get("session_id")
        if key:
            self.app.pages["network"].open_session(key)

    def add_session_status(self):
        status = MonitorDetailsCard("Đang đọc trạng thái…", "Chi tiết kỹ thuật của phiên", "Chưa có dữ liệu phiên.")
        self.status = status.summary
        self.details = status.body
        rate = self.rate_card = Card()
        self.rate_caption = text("", "section", True)
        rate.box.addWidget(self.rate_caption)
        self.chart = PacketRateChart("Chưa có số đo gói/giây", timestamps=True)
        rate.box.addWidget(self.chart, 1)
        self.add_split(status, rate).setSizes([600, 400])
        rate.hide()

    def replay_tab(self):
        replay = ContentTab()
        source_card = Card()
        source_card.box.addWidget(text("Phát lại ngoại tuyến từ bản ghi được phép. Ứng dụng không thu thêm gói tin.", "muted", True))
        self.source = constrained(combo([]))
        self.source.setAccessibleName("Tệp nguồn phát lại")
        self.source.setPlaceholderText("Chưa chọn bản ghi")
        self.speed = combo([(f"{x}×", float(x)) for x in (0.25, 0.5, 1, 2, 4, 8, 16)])
        select_value(self.speed, 1.0)
        controls = row()
        field(controls, "Bản ghi đã lưu", self.source)
        controls.addWidget(button("Thêm bản ghi", self.add_source, "upload"), 0, Qt.AlignmentFlag.AlignBottom)
        field(controls, "Tốc độ", self.speed)
        controls.setStretch(0, 3)
        controls.setStretch(2, 1)
        source_card.box.addLayout(controls)
        self.replay_start = button("Bắt đầu phát lại", self.start_replay, "play", "primary")
        self.replay_remove = button("Xóa bản ghi", self.remove_source, "trash")
        self.replay_view = button("Mở phiên mạng", lambda: self.open_network("replay"), "network")
        self.replay_view.hide()
        self.source.currentIndexChanged.connect(self.update_replay_controls)
        self.update_replay_controls()
        replay_actions = row(self.replay_start, self.replay_view)
        replay_actions.setSpacing(8)
        replay_actions.addStretch()
        replay_actions.addWidget(self.replay_remove)
        source_card.box.addLayout(replay_actions)
        self.replay_note = text("", "muted", True)
        self.replay_note.hide()
        source_card.box.addWidget(self.replay_note)
        replay.box.addWidget(source_card)
        return replay

    def read_inventory(self, refresh=True, returning_usb=None):
        try:
            interfaces = self.app.api.get("/api/interfaces", refresh="true")
        except (ApiError, OSError, HTTPException) as exc:
            interfaces = {"items": [], "message": f"Không đọc được thiết bị thu. {exc}"}

        def read_networks(rescan):
            return self.app.api.get(
                "/api/wifi/connection", include_available="true", refresh="true" if rescan else "false"
            )

        try:
            networks = read_networks(refresh)
            # NetworkManager can acknowledge Managed before its first Wi-Fi list is ready.
            # Wait on the worker and read its cache without triggering repeated scans.
            if returning_usb:
                for delay in (0.5, 1, 1.5, 2):
                    radio = networks.get("radios", {}).get(returning_usb, {})
                    if radio.get("mode") != "managed" or networks.get("status") == "unavailable":
                        break
                    if networks.get("status") == "available" and any(
                        n.get("interface_description") == returning_usb for n in networks["items"]
                    ):
                        break
                    time.sleep(delay)
                    networks = read_networks(False)
        except (ApiError, OSError, HTTPException) as exc:
            networks = {"items": [], "status": "unavailable", "message": f"Không đọc được Wi-Fi. {exc}"}
        return interfaces, networks

    def discover(self):
        if not self.mode_changing:
            self.request("discover", self.read_inventory, self.discovery)
            self.update_mode_button()

    def update_mode_button(self):
        if self.mode_changing:
            return
        name = (self.interface.currentData() or {}).get("name")
        radio = self.radios.get(name, {})
        mode = radio.get("mode")
        active = any(s.get("active") for s in self.states.values())
        eligible = (
            radio.get("usb")
            and radio.get("ifindex")
            and radio.get("phy") is not None
            and mode in ("managed", "monitor")
        )
        self.mode_button.setEnabled(bool(eligible) and not active and not self.disconnected
                                    and "discover" not in self.pending_requests)
        show_mode = sys.platform == "linux"
        self.mode_button.setVisible(show_mode)
        self.mode_label.setVisible(show_mode)
        self.mode_label.setText(f"{name} · {mode.title()}" if eligible else "Chọn USB Wi-Fi")
        self.mode_button.setText("Về Managed" if mode == "monitor" else "Chuyển sang Monitor")
        if mode == "monitor":
            self.mode_button.setToolTip("Bật lại Wi-Fi thường trên USB và cập nhật danh sách mạng.")
        else:
            self.mode_button.setToolTip(
                "Dùng USB chưa kết nối. Khi đã chọn mạng, USB sẽ chuyển đến kênh của mạng đó."
            )

    def switch_mode(self, then_start=False):
        if self.mode_changing or not self.mode_button.isEnabled():
            return
        device = self.interface.currentData()
        name = device["name"]
        radio = self.radios[name]
        target = "managed" if radio["mode"] == "monitor" else "monitor"
        if not confirm(
            self, "Xác nhận đổi chế độ USB",
            f"Chuyển {name} sang {target.title()} có thể làm thiết bị mất kết nối. "
            "Chỉ tiếp tục với thiết bị được phép. Ứng dụng sẽ yêu cầu xác thực hệ thống.",
            action="Đổi chế độ",
        ):
            return
        if not self.mode_button.isEnabled() or self.interface.currentData() != device or self.radios.get(name) != radio:
            self.app.notify("Trạng thái thiết bị đã thay đổi. Hãy kiểm tra lại.")
            return
        network = self.network.currentData() or {}
        frequency = (network.get("frequency_mhz") or 0) if target == "monitor" else 0
        self.mode_changing = True
        self.tabs.setEnabled(False)
        self.mode_label.setText(f"{name} · Chờ xác thực")
        self.mode_button.setText(f"Đang chuyển sang {target.title()}…")

        def change():
            try:
                self.app.host.switch_wifi_mode(device, radio, target, frequency)
                error = None
            except Exception as exc:
                error = str(exc) or "Không đổi được chế độ USB Wi-Fi."
            try:
                returning = not error and target == "managed"
                inventory = self.read_inventory(refresh=returning, returning_usb=name if returning else None)
            except Exception as exc:
                return error or f"Không kiểm tra được USB sau khi chuyển. {exc}", None
            return error, inventory

        def done(result):
            error, inventory = result
            self.mode_changing = False
            self.tabs.setEnabled(True)
            if inventory is None:
                self.radios = {}
                self.update_mode_button()
                self.app.error(RuntimeError(error))
                return
            self.discovery(inventory)
            actual = self.radios.get(name, {})
            if error:
                self.app.error(RuntimeError(error))
            elif (
                actual.get("ifindex") != radio["ifindex"]
                or actual.get("mode") != target
                or (frequency and actual.get("frequency_mhz") != frequency)
            ):
                self.app.error(RuntimeError("Chưa xác minh được chế độ hoặc kênh mới. Hãy đọc lại thiết bị."))
            else:
                channel = f" · Kênh {actual['channel']}" if actual.get("channel") else ""
                self.app.notify(f"{name} đã chuyển sang {target.title()}{channel}")
                if then_start and target == "monitor":
                    # The operator pressed Bắt đầu giám sát and accepted the mode
                    # change from that dialog, so the start continues without a
                    # second press. start_live re-validates the mode it now sees.
                    self.start_live()

        if self.request("mode-switch", change, done) is False:
            self.mode_changing = False
            self.tabs.setEnabled(True)
            self.update_mode_button()
            self.app.error(RuntimeError("Ứng dụng đang bận. Hãy thử lại."))

    def refresh_interfaces(self, items, radios):
        old = self.interface.currentData() or {}
        phy = self.radios.get(old.get("name"), {}).get("phy")
        self.radios = radios
        if sys.platform == "linux":
            items = [x for x in items if radios.get(x.get("name"), {}).get("usb")]
        selected = next(
            (i for i, x in enumerate(items, 1) if x["id"] == old.get("id") and
             x.get("name") and
             (phy is None or radios.get(x.get("name"), {}).get("phy", phy) == phy)), 0
        )
        if not selected and not self.interface_lost:
            # Follow one physical radio across a rename. Never infer mode from a name suffix.
            candidates = [
                i
                for i, x in enumerate(items, 1)
                if (radio := radios.get(x.get("name")))
                and (radio.get("mode") == "monitor" or len(items) == 1)
                and (not old or (phy is not None and radio.get("phy") == phy))
            ]
            if len(candidates) == 1:
                selected = candidates[0]
        if old and not selected:
            self.interface_lost = True
        with QSignalBlocker(self.interface):
            self.interface.clear()
            self.interface.addItem("Chọn USB Wi-Fi" if items else "Chưa tìm thấy USB Wi-Fi", None)
            for item in items:
                self.interface.addItem(item["description"], item)
            self.interface.setCurrentIndex(selected)

    @staticmethod
    def network_label(item, cached):
        name = item["ssid"] or "Mạng ẩn"
        if item.get("ssid_encoding") == "hex":
            name = "SSID hex " + name
        parts = [name]
        if item.get("band"):
            parts.append(item["band"])
        if item.get("channel"):
            parts.append(f"Kênh {item['channel']}")
        parts.extend([item["bssid"], item["interface_description"]])
        if cached:
            parts.append("Lần đọc trước")
        elif item.get("connected"):
            parts.append("Đang kết nối")
        return " · ".join(parts)

    def discovery(self, value):
        authorized_before = self.authorized.isChecked()
        ack_before = self.ack.isChecked()
        interfaces, networks = value
        self.refresh_interfaces(interfaces["items"], networks.get("radios", {}))
        previous = self.network.currentData()
        bssid_before = self.bssid.text()
        items = networks.get("items", [])
        cached = networks.get("status") == "cached"
        self.network_message = networks.get("message", "")
        placeholder = f"Chọn mạng · {len(items)} điểm phát"
        if cached:
            when = datetime.fromisoformat(networks["cached_at"]).astimezone().strftime("%H:%M")
            placeholder = f"Lần đọc lúc {when} · {len(items)} điểm phát"
            self.network_message += f" Đang dùng danh sách lúc {when}. Kiểm tra lại kênh trước khi bắt đầu."
        elif not items:
            placeholder = "Chưa có danh sách Wi-Fi"
            self.network_message += " Bạn có thể nhập BSSID thủ công."
        self.network.setEnabled(bool(items or previous))
        with QSignalBlocker(self.network):
            self.network.clear()
            self.network.addItem(placeholder, None)
            for item in items:
                self.network.addItem(self.network_label(item, cached), item)
                if (
                    previous
                    and previous["bssid"] == item["bssid"]
                    and previous.get("interface_description") == item.get("interface_description")
                ):
                    self.network.setCurrentIndex(self.network.count() - 1)
            if previous and not self.network.currentData():
                # A refresh can miss a radio, especially while NetworkManager takes it back.
                saved = dict(previous, connected=None, retained=True)
                self.network.addItem(self.network_label(saved, True), saved)
                self.network.setCurrentIndex(self.network.count() - 1)
        if previous:
            self.network_changed()
        self.keep_confirmations(bssid_before, authorized_before, ack_before)
        self.update_network_note()
        self.update_mode_button()
        self.diagnostic.setToolTip("")
        self.diagnostic.show()
        self.diagnostic.setText(interfaces.get("message") or (
            "Không còn thấy thiết bị đã chọn. Hãy chọn lại thiết bị thu." if self.interface_lost
            else "Chọn thiết bị để xem khả năng thu."))
        self.hardware.set(value)
        if self.interface.currentData():
            self.probe()
        else:
            self.live_start.setEnabled(False)

    def update_network_note(self):
        adapter = (self.interface.currentData() or {}).get("name")
        radio = self.radios.get(adapter, {})
        item = self.network.currentData() or {}
        note = self.network_message
        if item.get("retained"):
            note += " Wi-Fi đã chọn được giữ từ lần đọc trước. Hãy kiểm tra lại kênh."
        if radio.get("mode") == "monitor":
            channel = radio.get("channel")
            prior = item.get("channel")
            if channel and prior and channel != prior:
                note += f" {adapter} đang ở kênh {channel}, khác kênh {prior} đã ghi nhận. Ô tần số chỉ dùng để đối chiếu."
        self.network_note.setText(note.strip())
        self.network_note.setVisible(bool(note.strip()))

    def manual_network(self):
        if self.network.currentData():
            with QSignalBlocker(self.network):
                self.network.setCurrentIndex(0)
            self.frequency.clear()
            self.update_network_note()

    def keep_confirmations(self, bssid_before, authorized, ack):
        """Restore the consent ticks after a refresh that kept the same destination.

        Both ticks describe the network being monitored, not the card doing the
        monitoring: re-reading the device list, switching the USB out of and back
        into monitor mode, or picking a different capture card leaves the target
        BSSID alone and so leaves the acknowledgement standing. The consent is
        withdrawn when the destination itself changes — a different BSSID, or
        none at all — because that is a different network than the one the
        operator agreed to monitor.
        """
        now = self.bssid.text().strip()
        same = now.lower() == (bssid_before or "").strip().lower()
        self.authorized.setChecked(bool(authorized) and same and bool(now))
        self.ack.setChecked(ack and bool(now))

    def network_changed(self):
        network = self.network.currentData() or {}
        self.bssid.setText(network.get("bssid", ""))
        self.frequency.setText(str(network.get("frequency_mhz") or ""))
        self.authorized.setChecked(False)
        # A separate capture card explicitly chosen by the user wins.
        name = network.get("interface_description")
        if not self.interface_lost and not self.interface.currentData() and self.radios.get(name, {}).get("usb"):
            for index in range(1, self.interface.count()):
                if self.interface.itemData(index).get("name") == name:
                    self.interface.setCurrentIndex(index)
                    break
        self.update_network_note()

    def probe(self):
        item = self.interface.currentData()
        self.live_start.setEnabled(bool(item) and not self.disconnected and
                                   not any(s.get("active") for s in self.states.values()))
        if item:
            self.interface_lost = False
        self.update_network_note()
        self.update_mode_button()
        self.hardware.clear()
        self.hardware.setPlainText(
            "Thu liên tục đến khi bạn bấm Dừng giám sát. USB ở Monitor tự phân tích TCP/IP và DNS "
            "khi đọc được dữ liệu bên trong khung Wi-Fi.")
        self.support_state.setText("Đang kiểm tra thiết bị…" if item else "Chọn thiết bị để xem khả năng thu.")
        self.support_warnings.clear()
        self.support_warnings.hide()
        self.diagnostic.setToolTip("")
        self.diagnostic.setVisible(bool(item or self.interface.count()))
        self.diagnostic.setText("Đang kiểm tra thiết bị…" if item else "Chọn thiết bị để kiểm tra.")
        if item:
            key = item["id"]
            self.request(
                "probe-" + key,
                lambda: self.app.api.get("/api/interfaces/" + key + "/capabilities", refresh="true"),
                lambda value: (
                    self.capabilities(value) if (self.interface.currentData() or {}).get("id") == key else None
                ),
            )

    def capabilities(self, value):
        blockers = value.get("blockers") or []
        links = ", ".join(value.get("supported_link_types_current_mode") or []) or "chưa rõ"
        description = [
            f"Chế độ {value.get('current_mode') or 'chưa rõ'} · Kênh {value.get('current_channel') or '—'} · {links}"
        ]
        hints = []
        if value.get("monitor_mode") == "supported":
            if value.get("current_mode") == "managed":
                description[0] += " · Driver hỗ trợ Monitor Mode"
            hints.append("Driver hỗ trợ Monitor Mode. Phiên LIVE xác minh đường thu khi nhận được khung 802.11.")
        probe = value.get("evidence", {}).get("link_types", {})
        if probe.get("ok") is False:
            description.append("Dumpcap không đọc được định dạng liên kết. Xem Chẩn đoán thiết bị.")
        elif value.get("current_mode") == "managed" and "EN10MB" in links:
            hints.append("EN10MB là định dạng Ethernet thường gặp ở chế độ managed.")
        description.extend(
            "Card và driver hiện không báo hỗ trợ monitor mode. Kiểm tra adapter Wi-Fi tương thích."
            if item["code"] == "monitor_unsupported"
            else item["message"]
            for item in blockers
        )
        self.diagnostic.setToolTip("\n".join(hints))
        self.diagnostic.setText("\n".join(description))
        self.support_state.setText(wrap_long_words(description[0]))
        warnings = [line for line in (*hints, *description[1:]) if line]
        self.support_warnings.setText("\n".join(warnings))
        self.support_warnings.setVisible(bool(warnings))
        self.hardware.set(value)

    def show_frames(self, session, frames):
        if session != self.frame_session:
            self.frame_session = session
            self.last_frames = []
            self.freeze_frames.setChecked(False)
            self.frame_table.set([])
        visible = self.last_frames if self.freeze_frames.isChecked() else frames
        self.wifi_frames.setVisible(bool(visible))
        if self.freeze_frames.isChecked() or frames == self.last_frames:
            return
        rows = []
        for packet in frames:
            f = packet["fields"]
            try:
                clock = datetime.fromtimestamp(float(f["frame.time_epoch"])).strftime("%H:%M:%S.%f")[:-3]
            except (KeyError, TypeError, ValueError, OverflowError, OSError):
                clock = "—"
            rows.append(
                dict(
                    packet,
                    id=packet["source_row"],
                    job_id=session,
                    clock=clock,
                    kind=f.get("type"),
                    src=f.get("wlan.sa") or f.get("wlan.ta"),
                    dst=f.get("wlan.da") or f.get("wlan.ra"),
                    size=f.get("frame.len"),
                    signal=f.get("radiotap.dbm_antsignal"),
                )
            )
        self.frame_table.set(rows)
        self.last_frames = frames.copy()

    def start_live(self):
        try:
            from backend.app.api.schemas import CaptureStart
            from pydantic import ValidationError

            item = self.interface.currentData()
            if not item:
                raise ValueError("Chọn thiết bị thu.")
            # Everything that does not depend on the card mode is validated first,
            # so the mode prompt is never the thing standing between the operator
            # and an unrelated error message.
            if not self.authorized.isChecked():
                raise ValueError("Cần xác nhận quyền giám sát thụ động trên mạng đã chọn.")
            if not self.ack.isChecked():
                raise ValueError("Cần xác nhận tác động của chế độ Monitor lên kết nối của thiết bị.")
            if self.frequency.text().strip() and not self.frequency.text().strip().isdecimal():
                raise ValueError("Tần số đối chiếu phải là số nguyên theo MHz.")
            radio = self.radios.get(item.get("name"), {})
            if sys.platform == "linux" and radio.get("usb") and radio.get("mode") != "monitor":
                # Starting is the moment the operator expects capture to begin, so
                # ask for the mode change here rather than sending them back to a
                # separate button. Declining leaves everything as it was.
                if not self.mode_button.isEnabled():
                    raise ValueError("Chưa đổi được chế độ USB. Hãy đọc lại thiết bị rồi thử lại.")
                self.switch_mode(then_start=True)
                return
            body = CaptureStart(
                analysis_mode="auto", usb_monitor_only=sys.platform == "linux",
                interface_id=item["id"],
                network_bssid=self.bssid.text().strip(),
                authorized=self.authorized.isChecked(),
                monitor_mode_ack=self.ack.isChecked(),
                monitor_mode=True,
                record_capture=self.record.isChecked(),
                frequency_mhz=int(self.frequency.text()) if self.frequency.text().strip() else None,
                duration_seconds=None,
            ).model_dump()
        except ValidationError:
            self.app.error(ValueError("Kiểm tra lại thiết bị, BSSID đơn hướng và tần số từ 2300 đến 7125 MHz."))
            return
        except ValueError as exc:
            self.app.error(exc)
            return
        self.request(
            "start", lambda: self.app.api.request("POST", "/api/capture/start", body), lambda _: self.refresh()
        )

    def stop(self, mode):
        state = self.states.get(mode) or {}
        if state.get("active"):
            self.request(
                "stop",
                lambda: self.app.api.request(
                    "POST",
                    "/api/" + ("capture" if mode == "live" else "replay") + "/stop",
                    {"session_id": state["session_id"]},
                ),
                lambda _: self.refresh(),
            )

    def add_source(self):
        path = choose_file(self, "Thêm nguồn phát lại", True)
        if path:
            self.upload_source(path)

    def upload_source(self, path):
        def added(item):
            self.pending_source = item["id"]
            self.refresh()

        self.request(
            "source",
            lambda: self.app.api.request(
                "POST",
                "/api/replay/sources",
                params={"filename": Path(path).name},
                upload=path,
                max_upload=self.app.limits.get("capture_upload_bytes"),
            ),
            added,
        )

    def start_replay(self):
        source = self.source.currentData()
        if not source:
            self.app.error(ValueError("Chọn một bản ghi để phát lại."))
            return
        body = {"source_id": source["id"], "speed": self.speed.currentData()}
        self.request(
            "start_replay",
            lambda: self.app.api.request("POST", "/api/replay/start", body),
            lambda _: self.refresh(),
        )

    def remove_source(self):
        source = self.source.currentData()
        if source and confirm(self, "Xóa bản ghi", "Xóa bản ghi đang lưu trong ứng dụng?", True):
            self.request(
                "remove",
                lambda: self.app.api.request("DELETE", "/api/replay/sources/" + source["id"]),
                lambda _: self.refresh(),
            )

    def refresh(self):
        def read():
            try:
                live = self.app.api.get("/api/capture/status", include_frames="true")
                replay = self.app.api.get("/api/replay/status")
            except (ApiError, OSError, HTTPException) as exc:
                return exc
            try:
                sources = self.app.api.get("/api/replay/sources", limit=100)
            except (ApiError, OSError, HTTPException) as exc:
                sources = exc
            return live, replay, sources
        self.request("refresh", read)

    def update_replay_controls(self, *_):
        replay_active = (self.states.get("replay") or {}).get("active", False)
        live_active = (self.states.get("live") or {}).get("active", False)
        has_source = bool(self.source.currentData())
        self.source.setToolTip(escape(self.source.currentText()))
        can_edit = has_source and self.source.isEnabled() and not self.disconnected and not replay_active
        self.replay_start.setEnabled(can_edit and not live_active)
        self.replay_stop.setEnabled(replay_active)
        self.replay_remove.setEnabled(can_edit)
        self.replay_remove.setVisible(has_source)

    def update_sources(self, items):
        if items == self.sources and not self.pending_source:
            return
        selected = self.pending_source or (self.source.currentData() or {}).get("id")
        self.pending_source = None
        with QSignalBlocker(self.source):
            self.source.clear()
            for index, item in enumerate(items):
                self.source.addItem(item["filename"], item)
                if item["id"] == selected:
                    self.source.setCurrentIndex(index)
            if selected and not any(item["id"] == selected for item in items):
                self.source.setCurrentIndex(-1)
        self.sources = items.copy()

    def received(self, value):
        self.disconnected = isinstance(value, Exception)
        if self.disconnected:
            when = f" Dữ liệu cũ lúc {self.last_update}." if self.last_update else ""
            self.current_status.setText(f"Không đọc được trạng thái mới.{when} Thử lại bằng nút Làm mới.")
            self.current_status.setToolTip(escape(str(value)))
            self.pin_controls()
            for control in (self.live_start, self.replay_start, self.replay_remove, self.mode_button):
                control.setEnabled(False)
            return
        live, replay, sources = value
        live = live.copy()
        self.states = {"live": live, "replay": replay}
        self.last_update = datetime.now().strftime("%H:%M:%S")
        if not self.interface.count():
            self.interface.setPlaceholderText("Chưa đọc thiết bị")
        current = live if live["active"] else replay if replay["active"] else None
        active_mode = "live" if live["active"] else "replay"
        self.live_stop.setVisible(live["active"])
        self.replay_stop.setVisible(replay["active"])
        self.live_setup.setEnabled(current is None)
        self.source.setEnabled(not replay["active"] and not isinstance(sources, Exception))
        self.speed.setEnabled(not replay["active"])
        self.replay_view.setVisible(bool(replay.get("session_id")))
        self.current_status.setText(stream_line(active_mode, current) if current else "Chưa có phiên đang chạy")
        self.current_status.setToolTip(escape((current or {}).get("session_id") or ""))
        self.pin_controls()
        self.show_frames(live.get("session_id"), live.pop("recent_frames", []))
        error = live.get("error") or {}
        message = error.get("message", "")
        managed = (live.get("options") or {}).get("analysis_mode") == "network"
        self.network_view.setVisible(bool(live.get("session_id")))
        self.network_view.setEnabled(bool(live.get("session_id")))
        if error.get("code") == "unsupported_tshark":
            message = "Cần TShark 4.4.x, 4.6.x hoặc 5.0.x. Kiểm tra phiên bản bằng tshark -v."
        elif error.get("code") == "monitor_unsupported":
            message = (
                "LIVE đã dừng. Dumpcap từ chối yêu cầu bật Monitor Mode. "
                "Xem lỗi gốc trong Chi tiết kỹ thuật của phiên. Có thể phát lại bản ghi Wi-Fi 802.11 có sẵn."
            )
            diagnostic = live.get("diagnostics") or {}
            if diagnostic.get("current_mode") == "managed" and diagnostic.get("monitor_mode") == "supported":
                message = (
                    f"{diagnostic.get('name') or 'Card Wi-Fi'} đang ở chế độ managed. "
                    "Driver báo hỗ trợ Monitor Mode nhưng Dumpcap không bật được chế độ này. "
                    "Chọn thiết bị đã ở Monitor Mode rồi bắt đầu lại. Xem lỗi gốc trong Chi tiết kỹ thuật của phiên."
                )
        elif (
            not managed and error.get("code") == "no_observed_traffic"
            and (live.get("capture_evidence") or {}).get("captured_packets") == 0
        ):
            diagnostic = live.get("diagnostics") or {}
            channel = diagnostic.get("current_channel")
            location = f" trên kênh {channel}" if channel else ""
            message = (
                f"Dumpcap không thu được khung nào khớp với BSSID đã chọn{location}. "
                "Đối chiếu BSSID và kênh với cấu hình điểm phát của bạn. "
                "Ô Tần số (MHz) chỉ dùng để đối chiếu, không đổi kênh của card."
            )
        message = "\n".join(filter(None, (message or live.get("visibility_note"), live.get("traffic_note"), live.get("recording_note"))))
        self.live_error.setText(message)
        self.live_error.setVisible(bool(message))
        if not isinstance(sources, Exception):
            self.update_sources(sources["items"])
        note = []
        if replay.get("session_id"):
            name = (replay.get("source") or {}).get("filename")
            if name:
                prefix = "Đang phát" if replay["active"] else "Bản ghi của phiên trước"
                note.append(f"{prefix} · {wrap_long_words(name)}")
        if isinstance(sources, Exception):
            note.append(f"Không đọc được danh sách bản ghi. {sources}")
        self.replay_note.setText("\n".join(note))
        self.replay_note.setVisible(bool(note))
        self.update_replay_controls()
        lines = []
        for name, state in self.states.items():
            if state["status"] == "idle" and not (state.get("error") or state.get("adapter_restoration")):
                continue
            if not state["active"]:
                lines.append(stream_line(name, state))
            if name == "live" and state["status"] != "idle":
                verified = "đã xác minh" if state.get("capture_verified") else "chưa xác minh"
                lines.append(f"Đường thu TCP/IP {verified}" if managed else f"Đường thu 802.11 {verified}")
            if state.get("last_prediction"):
                p = state["last_prediction"]
                score = cell("prediction_score", p.get("prediction_score"))
                lines.append(
                    f"{MODES[name]} · Khung {p['source_row']} · {label(p.get('class_id'))} · "
                    f"điểm {score} · {cell('status', p['status'])}"
                    + (" · tạm thời" if p.get("results_provisional") else "")
                )
            original = (state.get("error") or {}).get("message")
            if original and (name == "replay" or original != message):
                lines.append(original)
            if state.get("adapter_restoration"):
                lines.append("Khôi phục: " + state["adapter_restoration"]["status"])
        self.status.setText("\n".join(lines))
        self.status.setVisible(bool(lines))
        self.details.set(self.states)
        stopping = live["status"] == "stopping"
        self.live_stop.setText("Đang dừng…" if stopping else "Dừng giám sát")
        self.live_stop.setEnabled(live["active"] and not stopping)
        self.live_start.setEnabled(bool(self.interface.currentData()) and current is None)
        self.update_mode_button()
        if self.chart.last_sample and (not current or self.chart.last_sample[0] != current.get("session_id")):
            self.chart.last_sample = None
            self.chart.set([], [])
        self.rate_caption.setText(
            ("Live" if live["active"] else "Replay") + " · gói/s theo giờ xử lý"
            if current else "Lưu lượng · Đang chờ phiên"
        )
        self.chart.sample(current)
        self.rate_card.setVisible(bool(current and self.chart.values))
