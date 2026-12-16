"""Native SOC workspaces over the shared loopback API."""

from datetime import datetime, time, timezone

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QBoxLayout,
    QComboBox,
    QGridLayout,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from backend.app.config import DEMO_CSV
from backend.app.services.report_summary import AUTO_NOTE

from .design import (
    Card,
    Chart,
    Metrics,
    ResultsTable,
    button,
    combo,
    text,
    wrap_long_words,
)
from .inspection import Analysis, SESSION_COLUMNS, display_session, inspect
from .presentation import (
    CLASS_DESCRIPTIONS,
    CLASS_FULL,
    CLASSES,
    MODES,
    cell,
    number,
)
from .qt_base import (
    Page,
    PaginatedPage,
    disclosure,
    row,
    save_file,
    select_value,
    split,
    technical,
)
from .wireless import Monitoring
from .settings import Settings
from .model_view import Model
from .reports import Reports
from .network import Network, plain

MODES_OPTIONS = [
    ("Tất cả nguồn", None),
    ("Tệp (Offline)", "offline"),
    ("Phát lại (Replay)", "replay"),
    ("Trực tiếp (Live)", "live"),
]
SEVERITIES = [("Thấp", "low"), ("Trung bình", "medium"), ("Cao", "high")]


class Dashboard(Page):
    def __init__(self, app):
        super().__init__(
            app,
            "dashboard",
            "Tổng quan an ninh",
            "AI tìm dấu hiệu bất thường trong dữ liệu Wi-Fi. Mở ứng dụng sẽ không tự thu dữ liệu từ mạng của bạn.",
        )
        self.flagged_count = None
        self.example = button("Mẫu AWID có nhãn", self.try_example, "play")
        self.example.setVisible(DEMO_CSV.is_file())
        self.new_file = button("Phân tích tệp mới", self.open_file, "upload", "primary")
        self.scope = text("Đang đọc các phiên hoàn tất…", "muted", True)
        top = row(self.scope)
        top.setStretch(0, 1)
        top.addWidget(self.example)
        top.addWidget(button("Giám sát mạng", lambda: app.navigate("live"), "live"))
        top.addWidget(self.new_file)
        self.box.addLayout(top)

        self.metrics = Metrics(
            ["Mẫu đã phân tích", "Đã phân loại", "AI đánh dấu", "Cảnh báo cần xem"],
            notes=["Số dòng CSV hoặc gói đọc được, gồm cả dữ liệu chỉ có TCP/IP.",
                   "Số mẫu đã có dự đoán. Phần còn lại thiếu đặc trưng hoặc chỉ có TCP/IP.",
                   "Dự đoán thuộc ba lớp bất thường, bao gồm dự đoán điểm thấp.",
                   "Cảnh báo còn hiệu lực cần xử lý hoặc vừa có thêm bằng chứng."],
            actions=[lambda: app.pages["history"].sessions(True), lambda: app.pages["history"].sessions(True),
                     lambda: app.pages["history"].open_flagged(self.flagged_count),
                     lambda: app.pages["alerts"].open_list(attention=True)],
        )
        self.metrics.setEnabled(False)
        self.box.addWidget(self.metrics)

        self.ai_summary = QWidget()
        summary = QVBoxLayout(self.ai_summary)
        summary.setContentsMargins(0, 0, 0, 0)
        summary.setSpacing(4)
        self.readout = text("Đang đọc kết quả AI…", "section", True)
        self.meaning = text("", "muted", True)
        summary.addWidget(self.readout)
        summary.addWidget(self.meaning)
        self.retained_action = button("Xem các dòng AI đánh dấu còn lưu",
                                      lambda: app.pages["history"].open_flagged(), "history")
        self.retained_action.hide()
        summary.addWidget(self.retained_action, 0, Qt.AlignmentFlag.AlignLeft)
        self.box.addWidget(self.ai_summary)

        self.timeline = Chart("bars", "Chưa có phiên phân tích hoàn tất.")
        self.timeline.setAccessibleName("Mẫu theo phiên")
        self.timeline.setMinimumHeight(168)
        timeline = Card("Số mẫu theo phiên")
        timeline.box.addWidget(self.timeline, 1)
        self.classes = Chart("donut", "Chưa có dữ liệu phân loại")
        self.classes.setMinimumHeight(168)
        self.classes.setAccessibleName("Phân bố dự đoán Wi-Fi theo lớp")
        classes = Card("Phân bố dự đoán")
        classes.box.addWidget(self.classes, 1)
        self.graphs = split(timeline, classes)
        self.graphs.setSizes([400, 600])
        self.splits.append(self.graphs)
        self.chart_denominator = text("", "muted")
        self.chart_open = False
        self.chart_toggle = button("Hiện biểu đồ", self.toggle_charts)
        self.chart_bar = row(text("Biểu đồ tổng hợp", "section"), self.chart_denominator, self.chart_toggle)
        self.chart_bar.setStretch(1, 1)
        self.chart_bar_widget = QWidget()
        self.chart_bar_widget.setLayout(self.chart_bar)
        self.chart_bar_widget.hide()
        self.box.addWidget(self.chart_bar_widget)
        self.charts = Card()
        self.charts.box.addWidget(self.graphs, 1)
        self.charts.hide()
        self.box.addWidget(self.charts)

        recent = QWidget()
        self.recent_layout = QBoxLayout(QBoxLayout.Direction.TopToBottom, recent)
        self.recent_layout.setContentsMargins(0, 0, 0, 0)
        self.recent_layout.setSpacing(12)
        self.network_job = None
        self.network_label = text("", "muted", True)
        self.network_label.hide()
        self.session_count = text("", "muted", True)
        self.network_open = button("Mở phiên", self.open_network_job, "network")
        self.network_dns = button("DNS", lambda: self.open_network_job("dns"))
        self.network_events = button("Nhóm sự kiện", lambda: self.open_network_job("incidents"))
        for control in (self.network_open, self.network_dns, self.network_events):
            control.hide()
        self.jobs = self.recent_table(
            "Phiên gần đây", SESSION_COLUMNS, "Chưa có phiên phân tích.", "status",
            button("Mở phiên đã chọn", lambda: self.open_job(self.jobs.current()), "analysis"),
            self.session_count,
        )
        self.jobs.table.doubleClicked.connect(lambda: self.open_job(self.jobs.current()))
        # A second stacked table pushed the first session rows below the fold at
        # 1366x768. Alerts keep their own page and this strip keeps one click there.
        self.alert_items = []
        # One strip instead of a second card: the counters, AI readout and session
        # table stay above the fold at 1366x768.
        self.alert_card = QWidget()
        alert_row = row(text("Cảnh báo gần đây", "section"))
        self.alert_text = text("Chưa có cảnh báo cần xem.", "muted", True)
        self.alert_open = button("Xem tất cả cảnh báo", lambda: app.pages["alerts"].open_list(), "chevron")
        alert_row.addWidget(self.alert_text, 1)
        alert_row.addWidget(self.alert_open)
        self.alert_card.setLayout(alert_row)
        self.box.addWidget(recent)
        self.box.addWidget(self.alert_card)
        self.saved_widgets = (recent,)
        for widget in (*self.saved_widgets, self.charts, self.alert_card):
            widget.hide()
        self.finish()

    def recent_table(self, title, columns, empty, color_by, action, note=None):
        card = Card()
        table = ResultsTable(columns, empty, self.viewport(), color_by=color_by, visible_rows=6)
        table.search.setPlaceholderText("Tìm trong bảng…")
        table.search.setToolTip("Lọc các dòng trong bảng này.")
        table.search.setMaximumWidth(240)
        table.search.setMinimumWidth(70)
        heading = row(text(title, "section"))
        if note is not None:
            heading.addWidget(note)
        heading.addStretch()
        heading.addWidget(table.search)
        heading.addWidget(action)
        card.box.addLayout(heading)
        if title == "Phiên gần đây":
            self.network_row = row(self.network_label, self.network_open, self.network_dns, self.network_events)
            self.network_row.setSpacing(8)
            self.network_row.addStretch()
            card.box.addLayout(self.network_row)
        card.box.addWidget(table)
        self.recent_layout.addWidget(card)
        return table

    def toggle_charts(self):
        self.chart_open = not self.chart_open
        self.graphs.setVisible(self.chart_open)
        self.charts.setVisible(self.chart_open)
        self.chart_toggle.setText("Ẩn biểu đồ" if self.chart_open else "Hiện biểu đồ")

    def open_network_job(self, tab="packets"):
        key = self.network_job
        if not key:
            self.app.notify("Chưa có phiên nào có dữ liệu mạng.")
            return
        self.app.pages["network"].open_session(key, tab)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        # Only share a row when both tables have room for their readable column widths.
        if hasattr(self, "recent_layout"):
            stacked = self.graphs.orientation() == Qt.Orientation.Vertical
            for chart in (self.timeline, self.classes):
                chart.setMinimumHeight(220 if stacked else 168)
            minimum = sum(col[2] for col in self.jobs.columns)
            scale = max(1, self.font().pixelSize() / 13)
            wide = self.viewport().width() >= (minimum + 95) * scale + 160
            self.recent_layout.setDirection(QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom)

    def try_example(self):
        self.app.navigate("analysis")
        self.app.pages["analysis"].try_example()

    def open_file(self):
        self.app.navigate("analysis")
        self.app.pages["analysis"].choose()

    def open_alert(self, *_):
        item = self.alert_items[0] if self.alert_items else None
        if item:
            self.app.pages["alerts"].open_list(alert_id=item["id"])

    def show_network(self, listing):
        rows = listing["items"]
        self.network_job = None
        self.network_label.hide()
        for control in (self.network_open, self.network_dns, self.network_events):
            control.setVisible(bool(rows))
        if rows:
            job = rows[0]
            self.network_job = job["id"]
            name = job.get("name") or job.get("filename") or job["id"]
            self.network_label.setText(wrap_long_words(
                f"Phiên mạng gần nhất: {cell('mode', job.get('mode'))} · {number(job.get('network_packets'))} gói · {name}"))
            self.network_label.setToolTip("Mã phiên " + job["id"])
            self.network_label.show()

    def refresh(self):
        self.request("network", lambda: self.app.api.get("/api/analysis/jobs", limit=1, session_list=True,
                                                       status="complete", network_only=True), self.show_network)
        self.request(
            "refresh",
            lambda: (
                self.app.api.get("/api/dashboard/stats"),
                self.app.api.get("/api/analysis/jobs", limit=6, session_list="true"),
                self.app.api.get("/api/alerts", limit=6, by_detection="true"),
            ),
        )

    def received(self, result):
        stats, jobs, alerts = result
        incomplete = set(stats.get("incomplete_counts") or ())
        stats = {k: v for k, v in stats.items() if k not in incomplete}
        self.flagged_count = flagged = stats.get("threat_predictions")
        retained = stats.get("retained_flagged")
        self.retained_action.setVisible(flagged is None and bool(retained))
        self.metrics.setEnabled(True)
        modes = stats.get("sessions_by_mode") or {}
        sources = "  ·  ".join(f"{cell('mode', k)} {number(v)}" for k, v in modes.items() if v)
        self.scope.setText("Phiên hoàn tất" + ("  ·  " + sources if sources else "")
                           + "  ·  Cảnh báo tính trên toàn kho")
        if stats.get("completed_sessions") == 0:
            self.readout.setText("Bắt đầu với CSV, PCAP hoặc PCAPNG")
            self.meaning.setText("Chọn “Phân tích tệp mới” để kiểm tra dữ liệu Wi-Fi hoặc TCP/IP trước khi chạy.")
        elif any(stats.get(key) is None for key in ("completed_sessions", "predicted_samples", "threat_predictions")):
            self.readout.setText("Thiếu số liệu tổng hợp của một số phiên")
            self.meaning.setText("Dấu — chỉ số liệu chưa xác định. Lịch sử chỉ liệt kê các dòng còn lưu.")
        elif not stats.get("predicted_samples") and not flagged:
            self.readout.setText("Chưa có mẫu Wi-Fi đã phân loại")
            self.meaning.setText("Mở phiên hoàn tất để xem dữ liệu mạng hoặc nguyên nhân thiếu đặc trưng. Chưa thể kết luận về an toàn mạng.")
        else:
            if flagged and retained == 0:
                self.readout.setText("Chỉ còn số tổng hợp")
                detail = "Các dòng bất thường không còn được lưu để tra cứu."
            elif flagged:
                self.readout.setText(f"Còn {number(retained)} dòng đánh dấu để tra cứu"
                                     if retained is not None else "Chọn “AI đánh dấu” để lọc dòng còn lưu")
                detail = "Mở lịch sử để đọc từng dòng và giải thích dự đoán."
            else:
                self.readout.setText("Chưa có dự đoán bất thường trong phạm vi này")
                detail = "Không thể suy ra mạng an toàn khi chưa quan sát đủ dữ liệu."
            self.meaning.setText(detail + " Điểm AI chưa hiệu chỉnh; một cảnh báo có thể gộp nhiều mẫu.")
        self.metrics.set(
            [
                stats.get(k)
                for k in ("samples", "predicted_samples", "threat_predictions", "alerts_requiring_attention")
            ]
        )
        has_data = bool(
            jobs["items"] or alerts["items"] or stats.get("completed_sessions") or stats.get("current_stream")
        )
        # The summary strip is part of the recent-session card area, not an opt-in
        # panel, so it follows the same "has data" rule as the table.
        for widget in (*self.saved_widgets, self.alert_card):
            widget.setVisible(has_data)
        modes = stats.get("sessions_by_mode") or {}
        completed = stats.get("completed_sessions")
        if completed is None:
            self.session_count.setText("")
        else:
            parts = [f"{number(completed)} phiên hoàn tất"]
            for key, label in (("live", "Live"), ("replay", "Replay"), ("offline", "Offline")):
                if modes.get(key):
                    parts.append(f"{number(modes[key])} {label}")
            self.session_count.setText("  ·  ".join(parts))
        total = stats.get("samples")
        classified = stats.get("predicted_samples")
        self.chart_denominator.setText(
            f"{number(total)} mẫu đã phân tích · {number(classified)} mẫu đã phân loại"
            if total is not None and classified is not None else "")
        points = [x for x in stats.get("timeline") or [] if x.get("samples") is not None]
        self.timeline.empty = "Chưa có số mẫu theo phiên."
        self.classes.empty = ("Thiếu phân bố lớp của một số phiên." if "class_counts" in incomplete
                              else "Chưa có dữ liệu phân loại")
        # The counters and newest session must stay readable without scrolling;
        # the graph bar shows the denominator even while the panels are closed.
        has_charts = bool(stats.get("completed_sessions") or points)
        self.chart_bar_widget.setVisible(has_charts)
        self.graphs.setVisible(has_charts and self.chart_open)
        self.charts.setVisible(has_charts and self.chart_open)
        self.timeline.set([x["samples"] for x in points], [x["timestamp"] or "" for x in points])
        counts = stats.get("class_counts") or {}
        self.classes.set([counts.get(k) for k in CLASSES], list(CLASSES.values()))
        self.jobs.set([display_session(item) for item in jobs["items"][:6]])
        self.alert_items = alerts["items"][:6]
        self.show_alerts(self.alert_items, stats)

    def show_alerts(self, items, stats):
        if not items:
            self.alert_text.setText("Chưa có cảnh báo cần xem.")
            self.alert_open.setEnabled(False)
            return
        self.alert_open.setEnabled(True)
        newest = display_detection(items[0])
        by_mode = stats.get("alerts_by_mode") or {}
        wifi = sum((row.get("open") or 0) + (row.get("investigating") or 0) for row in by_mode.values())
        attention = stats.get("alerts_requiring_attention")
        head = f"{number(len(items))} cảnh báo gần đây"
        if attention is not None:
            head = f"Còn {number(attention)} cảnh báo cần xem"
        self.alert_text.setText(wrap_long_words(
            f"{head} · {number(wifi)} chưa xử lý · Mới nhất: {cell('title', newest.get('title'))}"
            f" ({newest.get('detected_time')}) · {cell('severity', newest.get('severity'))}"
        ))

    def open_job(self, job):
        if job and job.get("analysis_mode") == "network":
            self.app.pages["network"].open_session(job["id"])
        elif job:
            if self.app.pages["analysis"].choose_job(job["id"]) is not False:
                self.app.navigate("analysis")
        else:
            self.app.notify("Chọn phiên muốn mở trong bảng.")


def detection_bound(value, end=False):
    value = value.strip()
    if not value:
        return None
    if "/" in value:
        day, *clock = value.split(maxsplit=1)
        date = datetime.strptime(day, "%d/%m/%Y").date()
        if clock:
            fmt = "%H:%M:%S" if clock[0].count(":") == 2 else "%H:%M"
            local_time = datetime.strptime(clock[0], fmt).time()
            if end:
                local_time = local_time.replace(second=local_time.second if fmt.endswith("%S") else 59, microsecond=999999)
        else:
            local_time = time.max if end else time.min
        moment = datetime.combine(date, local_time)
    else:
        moment = datetime.fromisoformat(value)
        if end and len(value) == 10:
            moment = datetime.combine(moment.date(), time.max)
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds")


def display_detection(item):
    raw = item.get("detected_at") or item.get("timestamp")
    stamp = datetime.fromisoformat(raw).astimezone() if raw else None
    if item.get("session_name") and item["session_name"] != item.get("filename"):
        item = dict(item, filename=f"{item['session_name']} · {item.get('filename') or '—'}")
    return dict(item, ssid=item.get("ssid") or "Không xác định",
                detected_time=stamp.strftime("%d/%m/%Y %H:%M:%S") if stamp else "—",
                detected_date=stamp.strftime("%d/%m/%Y") if stamp else "—")


class ResultFilters(QWidget):
    """Wrap the search and selectors together before the selected text is elided."""

    def __init__(self, query, *selectors):
        super().__init__()
        self.fields = (query, *selectors)
        self.grid = QGridLayout(self)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setSpacing(8)
        self.arrange(2)

    def arrange(self, columns):
        self.columns = columns
        for i, field in enumerate(self.fields):
            self.grid.addWidget(field, i // columns, i % columns)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        metrics = self.fontMetrics()
        needed = metrics.horizontalAdvance("Tìm theo mã phiên…") + 4 * self.grid.spacing()
        for selector in self.fields[1:]:
            needed += max(metrics.horizontalAdvance(selector.itemText(i)) for i in range(selector.count())) + 56
        columns = 4 if self.width() >= needed else 2
        if self.columns != columns:
            self.arrange(columns)


class ResultsPage(PaginatedPage):
    def init_filters(self, placeholder):
        self.filters = {"by_detection": "true"} if self.name == "alerts" else {}
        self.query = QLineEdit()
        self.query.setPlaceholderText(placeholder)
        self.query.setClearButtonEnabled(True)
        self.query.setAccessibleName(placeholder.rstrip("…"))
        self.query.setMaxLength(128)
        self.mode = combo(MODES_OPTIONS)
        self.mode.setAccessibleName("Nguồn dữ liệu")
        self.search_timer = self.debounce(self.query, self.apply)
        self.query.returnPressed.connect(self.apply)

    def add_filters(self, card, *selectors):
        card.box.addWidget(ResultFilters(self.query, self.mode, *selectors))
        for selector in (self.mode, *selectors):
            selector.activated.connect(self.apply)
        self.more_filters = QWidget()
        self.filter_box = QVBoxLayout(self.more_filters)
        self.filter_box.setContentsMargins(0, 0, 0, 0)
        self.filter_box.setSpacing(8)
        self.filter_toggle = disclosure("Lọc thêm", self.more_filters)
        self.filter_toggle.setToolTip("Lọc theo thời gian phát hiện hoặc tìm trong trang hiện tại (Ctrl+F).")
        self.range_note = text("Đang đọc kết quả…", "muted", True)
        line = row(self.range_note, self.filter_toggle)
        line.setStretch(0, 1)
        card.box.addLayout(line)
        card.box.addWidget(self.more_filters)
        self.from_time = QLineEdit()
        self.to_time = QLineEdit()
        for edit, label in ((self.from_time, "Từ"), (self.to_time, "Đến")):
            edit.setPlaceholderText(label + " · dd/MM/yyyy")
            edit.setAccessibleName(label + " ngày giờ phát hiện")
            edit.setToolTip("Theo giờ máy, dd/MM/yyyy HH:mm:ss. Có thể bỏ phần giờ hoặc giây, hoặc nhập ISO 8601 kèm múi giờ.")
            edit.setClearButtonEnabled(True)
            edit.returnPressed.connect(self.apply)
        self.order = combo([("Mới nhất", False), ("Cũ nhất", True)])
        self.order.currentIndexChanged.connect(self.apply)
        self.order.setToolTip("Sắp xếp toàn bộ kết quả theo thời gian phát hiện.")
        self.filter_box.addLayout(row(self.from_time, self.to_time, self.order, button("Áp dụng", self.apply, "filter")))
        self.filter_toggle.toggled.connect(self.describe_filters)

    def describe_filters(self, *_):
        count = sum(bool(value) for value in (
            self.filters.get("from_time"), self.filters.get("to_time"),
            self.order.currentData(), self.table.search.text(),
        ))
        prefix = "▾  " if self.filter_toggle.isChecked() else "▸  "
        self.filter_toggle.setText(prefix + (f"Lọc thêm ({count})" if count else "Lọc thêm"))

    def find_in_page(self):
        self.filter_toggle.setChecked(True)
        self.table.search.setFocus(Qt.FocusReason.ShortcutFocusReason)
        self.table.search.selectAll()

    def apply(self):
        self.search_timer.stop()
        try:
            start = detection_bound(self.from_time.text())
            end = detection_bound(self.to_time.text(), end=True)
            if start and end and start > end:
                raise ValueError
        except (ValueError, OverflowError, OSError):
            self.app.error(ValueError("Kiểm tra khoảng thời gian phát hiện (dd/MM/yyyy HH:mm:ss)."))
            return
        self.offset = 0
        self.await_results()
        self.filters = dict(q=self.query.text(), mode=self.mode.currentData(), from_time=start, to_time=end,
                            ascending=str(self.order.currentData()).lower(), **self.filter_values())
        if self.name == "alerts":
            self.filters["by_detection"] = "true"
        self.describe_filters()
        header = self.table.table.horizontalHeader()
        section = header.sortIndicatorSection()
        if section < 0 or self.table.columns[section][0] != "detected_time":
            section = self.date_column
        order = Qt.SortOrder.AscendingOrder if self.order.currentData() else Qt.SortOrder.DescendingOrder
        header.setSortIndicator(section, order)
        self.table.proxy.sort(-1)
        self.refresh()

    def await_results(self):
        self.table.table.clearSelection()
        self.table.table.setEnabled(False)
        self.range_note.setText("Đang đọc kết quả theo bộ lọc…")
        self.table.empty_label.setText("Đang đọc kết quả…")
        self.table.stack.setCurrentIndex(1)

    def page(self, step):
        self.await_results()
        super().page(step)

    def refresh_failed(self, exc):
        self.range_note.setText(f"Không thể cập nhật danh sách. {exc}")
        if not self.table.table.isEnabled():
            self.table.empty_label.setText("Bấm Làm mới để thử lại.")
        self.app.error(exc)

    def reset_filters(self, *choices):
        """Clear hidden search, time and sort state before following a dashboard counter."""
        self.search_timer.stop()
        for edit in (self.query, self.from_time, self.to_time, self.table.search):
            edit.clear()
        for control in (self.mode, self.order, *choices):
            with QSignalBlocker(control):
                control.setCurrentIndex(0)
        self.filter_toggle.setChecked(False)
        self.search_timer.stop()
        self.verticalScrollBar().setValue(0)
        self.table.table.scrollToTop()

    def sort_detection(self, section, order):
        if section < 0 or self.table.columns[section][0] != "detected_time":
            return
        ascending = order == Qt.SortOrder.AscendingOrder
        self.table.proxy.sort(-1)
        if self.order.currentData() != ascending:
            select_value(self.order, ascending)

    def load_page(self, **params):
        return self.app.api.get("/api/" + self.name, **params)

    def add_results(self, card, columns, empty):
        self.box.setSpacing(12)
        card.box.setSpacing(10)
        columns.extend([
            ("ssid", "Tên Wi-Fi", 93, 7),
            ("detected_time", "Phát hiện", 150, 2),
        ])
        self.date_column = next(i for i, col in enumerate(columns) if col[0] == "detected_time")
        self.table = ResultsTable(columns, empty, self.viewport())
        self.empty_message = empty
        self.table.empty_label.setText("Đang đọc kết quả…")
        self.table.search.setPlaceholderText("Chỉ tìm trong trang hiện tại…")
        self.table.search.setAccessibleName("Tìm trong trang hiện tại")
        self.table.search.setToolTip("Chỉ lọc những dòng đã tải ở trang hiện tại.")
        self.filter_box.addWidget(self.table.search)
        self.table.search.textChanged.connect(self.describe_filters)
        self.table.search.textChanged.connect(self.show_page_count)
        self.describe_filters()
        shortcut = QShortcut(QKeySequence.StandardKey.Find, self, self.find_in_page)
        shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
        header = self.table.table.horizontalHeader()
        header.sortIndicatorChanged.connect(self.sort_detection)
        header.setSortIndicator(self.date_column, Qt.SortOrder.DescendingOrder)
        header.setToolTip("Giờ và ngày phát hiện sắp xếp toàn bộ kết quả. Các cột khác sắp xếp trang hiện tại.")
        card.box.addWidget(self.table)
        self.pager(card.box, self.page)
        self.box.addWidget(card)
        self.table.keep_pager_visible(self.content, self.next)
        self.displayed_offset = 0
        self.result_total = None

    def show_page_count(self):
        if self.result_total is None or not self.table.table.isEnabled():
            return
        local = bool(self.table.search.text())
        if local:
            self.range_note.setText(f"{number(self.table.proxy.rowCount())} dòng khớp trên trang này"
                                    f"  ·  {number(self.result_total)} kết quả trước khi lọc trong trang")
        else:
            self.range_note.setText(self.scope_note(self.result_total))
        self.table.empty_label.setText("Không có dòng khớp trên trang này." if local else self.empty_message)

    def received(self, value):
        if value["offset"] and value["offset"] >= value["total"]:
            self.offset = max(0, (value["total"] - 1) // value["limit"] * value["limit"])
            self.refresh()
            return
        self.table.table.setEnabled(True)
        self.table.empty_label.setText(self.empty_message)
        self.table.set([display_detection(item) for item in value["items"]])
        self.table.stack.setCurrentIndex(0 if self.table.proxy.rowCount() else 1)
        if self.displayed_offset != value["offset"]:
            self.table.table.scrollToTop()
            self.displayed_offset = value["offset"]
        self.page_info(value)
        self.result_total = value["total"]
        self.show_page_count()

    def scope_note(self, total):
        return f"{number(total)} kết quả theo bộ lọc · Giờ máy tại thời điểm phát hiện"

    def page_parameters(self):
        size = self.app.page_size
        if getattr(self, "last_size", size) != size:
            self.offset = self.offset // size * size
        self.last_size = size
        return dict(super().page_parameters(), **self.filters)


class History(ResultsPage):
    def __init__(self, app):
        super().__init__(
            app,
            "history",
            "Lịch sử dự đoán",
            "Tìm theo tên Wi-Fi hoặc tệp. Giờ phát hiện là lúc AI phân loại, theo giờ máy.",
        )
        self.aggregate = None
        self.explain_button = button("Giải thích mẫu", self.explain, "model", "primary")
        self.explain_button.setEnabled(False)
        self.explain_button.setToolTip("Chọn một dòng rồi nhấn Enter để xem giải thích và khung đã lưu.")
        actions = row(
            button("Xem theo phiên", self.sessions, "list"),
            button("Mạng và DNS", lambda: app.pages["network"].open_session(), "network"),
        )
        actions.addStretch()
        actions.addWidget(self.explain_button)
        self.box.addLayout(actions)
        self.init_filters("Tìm Wi-Fi, tệp, nhãn, mã phiên…")
        card = Card()
        self.category = combo(
            [("Tất cả nhóm", None), ("AI đánh dấu", "flagged")] + [(CLASSES[key], index) for index, key in enumerate(CLASSES)]
        )
        self.quality = combo(
            [
                ("Tất cả chất lượng", None),
                ("Đã phân loại", "predicted"),
                ("Điểm thấp", "low_confidence"),
                ("Không đủ dữ liệu", "insufficient_data"),
            ]
        )
        self.category.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.category.setMinimumContentsLength(10)
        self.category.view().setMinimumWidth(180)
        self.category.setToolTip("\n".join(CLASS_FULL[key] for key in CLASS_DESCRIPTIONS))
        self.category.setAccessibleName("Nhóm dự đoán")
        self.quality.setAccessibleName("Chất lượng dự đoán")
        self.add_filters(card, self.category, self.quality)
        self.add_results(
            card,
            [
                ("source_row", "Dòng / gói", 92, 1),
                ("predicted_label", "Dự đoán", 115, 2),
                ("prediction_score", "Điểm", 72, 1),
                ("status", "Chất lượng", 136, 2),
                ("mode", "Nguồn", 84, 2),
                ("filename", "Phiên / tệp", 132, 11),
            ],
            "Chưa có kết quả phù hợp với bộ lọc.",
        )
        self.review = review = Card()
        review.hide()
        self.table.selected.connect(self.review_target)
        self.table.table.activated.connect(self.explain)
        self.review_id = None
        self.review_hint = text("Chọn dự đoán bất thường đủ điểm, chưa có cảnh báo.", "muted", True)
        self.review_fields = QWidget()
        fields = QVBoxLayout(self.review_fields)
        fields.setContentsMargins(0, 0, 0, 0)
        fields.setSpacing(8)
        self.review_toggle = disclosure("Đề nghị kiểm tra", self.review_fields)
        self.review_toggle.setToolTip("Tạo cảnh báo để kiểm tra mẫu này. Dự đoán chưa xác nhận có tấn công.")
        review.box.addLayout(row(self.review_toggle, self.review_hint))
        review.box.addWidget(self.review_fields)
        self.review_title = QLineEdit()
        self.review_title.setMaxLength(160)
        self.review_title.setPlaceholderText("Tiêu đề cảnh báo")
        self.review_note = QLineEdit()
        self.review_note.setMaxLength(1000)
        self.review_note.setPlaceholderText("Bằng chứng và ghi chú bắt buộc")
        self.review_severity = combo(SEVERITIES)
        self.review_severity.setAccessibleName("Mức ưu tiên đề nghị")
        fields.addLayout(row(self.review_title, self.review_severity))
        self.review_button = button("Tạo cảnh báo", self.create_review, "alerts")
        self.review_button.setEnabled(False)
        self.table.table.selectionModel().selectionChanged.connect(self.check_review_target)
        note_line = row(self.review_note, self.review_button)
        note_line.setStretch(0, 1)
        fields.addLayout(note_line)
        self.detail = technical(review.box, "Bằng chứng dòng đã chọn", 180)
        self.table.selected.connect(self.detail.set)
        self.box.addWidget(review)
        self.finish()

    def sessions(self, completed=False):
        self.app.navigate("analysis")
        self.app.pages["analysis"].open_sessions(completed=completed)

    def explain(self, *_):
        inspect(self, self.table.current(), current=self.table.current)

    def open_flagged(self, count=None):
        self.reset_filters(self.category, self.quality)
        select_value(self.category, "flagged")
        self.aggregate = count
        self.apply()
        self.app.navigate("history")

    def scope_note(self, total):
        if self.filters.get("flagged"):
            broad = not any(self.filters.get(k) for k in ("q", "mode", "status", "from_time", "to_time"))
            if broad and self.aggregate is not None and self.aggregate != total:
                return (f"Còn {number(total)} dòng chi tiết · Tổng quan ghi {number(self.aggregate)} mẫu khi mở. "
                        "Số tổng hợp có thể gồm các dòng không còn lưu hoặc dữ liệu đã thay đổi.")
            return f"{number(total)} dòng còn lưu thuộc ba lớp bất thường · Có thể gồm điểm thấp."
        return f"{number(total)} dòng còn lưu  ·  Theo giờ máy khi phân loại"

    def filter_values(self):
        category = self.category.currentData()
        return dict(
            flagged=category == "flagged",
            class_id=None if category == "flagged" else category,
            status=self.quality.currentData(),
        )

    def received(self, value):
        super().received(value)
        self.check_review_target()

    def check_review_target(self, *_):
        if not self.table.current():
            self.review_id = None
            self.explain_button.setEnabled(False)
            self.review.hide()
            self.review_toggle.setChecked(False)
            self.detail.clear()
            self.review_title.clear()
            self.review_note.clear()
            self.review_hint.setText("Chọn dự đoán bất thường đủ điểm, chưa có cảnh báo.")
            self.review_button.setEnabled(False)

    def review_target(self, item):
        self.explain_button.setEnabled(True)
        self.review.show()
        if self.review_id != item.get("id"):
            self.review_title.clear()
            self.review_note.clear()
            self.review_toggle.setChecked(False)
        self.review_id = item.get("id")
        eligible = item.get("class_id") in (1, 2, 3) and item.get("status") == "predicted" and not item.get("alert_id")
        self.review_button.setEnabled(eligible)
        self.review_toggle.setEnabled(eligible)
        if not eligible:
            self.review_toggle.setChecked(False)
        self.review_hint.setText(
            f"Dòng / khung {item.get('source_row', '—')} · phiên {(item.get('job_id') or '—')[:8]}" if eligible
            else "Mẫu đã có cảnh báo." if item.get("alert_id")
            else "Chỉ có thể đề nghị kiểm tra dự đoán bất thường đủ điểm đã hoàn tất."
        )
        self.review_hint.setToolTip("Mã phiên " + (item.get("job_id") or "—"))

    def create_review(self):
        selected = self.table.current()
        if not selected:
            self.app.error(ValueError("Chọn một dòng kết quả để tạo cảnh báo."))
            return
        body = {
            "detection_id": selected["id"],
            "title": self.review_title.text().strip(),
            "note": self.review_note.text().strip(),
            "severity": self.review_severity.currentData(),
        }
        if not body["title"] or not body["note"]:
            self.app.notify("Nhập cả tiêu đề và ghi chú trước khi lưu.", True)
            return
        def created(_):
            if self.review_id == body["detection_id"]:
                self.review_button.setEnabled(False)
            self.app.notify("Đã lưu. Mở trang Cảnh báo để xem lại.")
            self.refresh()
            self.app.pages["dashboard"].refresh()
        self.request(
            "review",
            lambda: self.app.api.request("POST", "/api/alerts", body),
            created,
        )


class Alerts(ResultsPage):
    def __init__(self, app):
        super().__init__(
            app,
            "alerts",
            "Cảnh báo",
            "Tên Wi-Fi và thời gian phát hiện lấy theo mẫu đầu tiên của cảnh báo, theo giờ máy.",
        )
        self.current = None
        self.target = None
        self.drafts = {}
        self.saving = None
        sources = Card()
        wifi_side = QVBoxLayout()
        wifi_side.setSpacing(4)
        wifi_side.addWidget(text("Cảnh báo Wi-Fi", "section"))
        wifi_side.addWidget(text("Theo mẫu phân loại của mô hình Wi-Fi.", "muted", True))
        network_side = QVBoxLayout()
        network_side.setSpacing(4)
        network_side.addWidget(text("Mạng theo phiên", "section"))
        network_side.addWidget(text("Sự kiện TCP/IP và DNS trong từng phiên.", "muted", True))
        network_row = row(button("Mở cảnh báo mạng", lambda: app.pages["network"].open_session(tab="events"), "network"))
        network_row.addStretch()
        network_side.addLayout(network_row)
        network_side.addStretch()
        halves = QGridLayout()
        halves.setContentsMargins(0, 0, 0, 0)
        halves.setHorizontalSpacing(24)
        halves.addLayout(wifi_side, 0, 0)
        halves.addLayout(network_side, 0, 1)
        halves.setColumnStretch(0, 1)
        halves.setColumnStretch(1, 1)
        halves.setAlignment(Qt.AlignmentFlag.AlignLeft)
        sources.box.addLayout(halves)
        self.box.addWidget(sources)
        self.init_filters("Tìm Wi-Fi, sự kiện, tệp…")
        card = Card()
        self.severity = combo([("Tất cả mức độ", None)] + SEVERITIES)
        self.lifecycle = combo(
            [
                ("Tất cả trạng thái", None),
                ("Cần xem", "attention"),
                ("Chưa xử lý", "open"),
                ("Đang xem xét", "investigating"),
                ("Đã xử lý", "resolved"),
            ]
        )
        self.severity.setAccessibleName("Mức ưu tiên")
        self.lifecycle.setAccessibleName("Tình trạng xử lý")
        self.add_filters(card, self.severity, self.lifecycle)
        self.add_results(
            card,
            [
                ("title", "Sự kiện", 98, 10),
                ("severity", "Mức độ", 84, 2),
                ("status", "Xử lý", 112, 2),
                ("sample_count", "Số mẫu", 68, 1),
                ("evidence_status", "Bằng chứng", 116, 2),
                ("mode", "Nguồn", 82, 2),
                ("filename", "Tên tệp", 102, 8),
            ],
            "Chưa có cảnh báo phù hợp.",
        )
        self.review = review = Card("Xử lý sự kiện")
        self.description = text("Chọn một cảnh báo để đọc bằng chứng.", "muted", True)
        review.box.addWidget(self.description)
        self.description.setTextFormat(Qt.TextFormat.PlainText)
        self.evidence = combo([])
        self.evidence.setAccessibleName("Mẫu liên quan còn lưu")
        self.open_evidence = button("Giải thích mẫu", self.explain, "model")
        self.in_network = button("Mạng cùng phiên", self.open_network, "network")
        evidence_line = row(self.evidence, self.open_evidence, self.in_network)
        evidence_line.setStretch(0, 1)
        review.box.addLayout(evidence_line)
        self.next_status = combo(
            [("Đang xem xét", "investigating"), ("Chưa xử lý", "open"), ("Đã xử lý", "resolved")]
        )
        self.override = combo([("Theo chính sách", "policy")] + SEVERITIES)
        self.next_status.setAccessibleName("Trạng thái xử lý")
        self.override.setAccessibleName("Mức ưu tiên")
        choices = row(text("Xử lý", "muted"), self.next_status, text("Ưu tiên", "muted"), self.override)
        choices.setStretch(1, 1)
        choices.setStretch(3, 1)
        review.box.addLayout(choices)
        self.note = QLineEdit()
        self.note.setPlaceholderText("Ghi chú xử lý, tối đa 1.000 ký tự")
        self.note.setMaxLength(1000)
        self.save_button = button("Lưu cập nhật", self.save, "check", "primary")
        self.save_button.setEnabled(False)
        note_line = row(self.note, self.save_button)
        note_line.setStretch(0, 1)
        review.box.addLayout(note_line)
        self.detail = technical(review.box, "Bằng chứng và khuyến nghị", 220)
        self.table.selected.connect(self.select)
        self.table.table.activated.connect(lambda *_: self.ensureWidgetVisible(self.description))
        self.table.table.selectionModel().selectionChanged.connect(self.selection_changed)
        self.box.addWidget(review)
        self.clear_detail()
        self.finish()

    def filter_values(self):
        state = self.lifecycle.currentData()
        return dict(severity=self.severity.currentData(), status=None if state == "attention" else state,
                    attention=state == "attention")

    def open_list(self, *, attention=False, alert_id=None):
        self.reset_filters(self.lifecycle, self.severity)
        if attention:
            select_value(self.lifecycle, "attention")
        if alert_id:
            self.query.setText(alert_id)
        self.apply()
        self.app.navigate("alerts")

    def scope_note(self, total):
        if self.filters.get("attention"):
            return f"{number(total)} cảnh báo chưa xử lý, đang xem xét hoặc có thêm bằng chứng sau xử lý. Đã loại bằng chứng mất hiệu lực."
        return f"{number(total)} cảnh báo còn hiệu lực"

    def form(self):
        return self.next_status.currentData(), self.override.currentData(), self.note.text()

    def remember(self):
        if self.current:
            key = self.current["id"]
            if self.form() != self.original:
                self.drafts[key] = self.form()
            else:
                self.drafts.pop(key, None)

    def selection_changed(self, *_):
        if not self.table.current():
            self.clear_detail()

    def received(self, data):
        super().received(data)
        self.selection_changed()

    def clear_detail(self):
        self.remember()
        self.review.hide()
        self.target = self.current = None
        self.note.clear()
        self.detail.clear()
        self.description.setText("Chọn một cảnh báo để đọc bằng chứng.")
        self.evidence.clear()
        for control in (self.evidence, self.in_network, self.open_evidence, self.note, self.next_status, self.override, self.save_button):
            control.setEnabled(False)

    def discard_sessions(self, keys):
        if self.current and self.current.get("job_id") in keys:
            self.clear_detail()
        self.refresh()

    def select(self, selected):
        self.clear_detail()
        self.review.show()
        self.target = selected["id"]
        self.description.setText("Đang đọc bằng chứng…")
        self.load_target()

    def load_target(self):
        key = self.target
        if not key or "detail" in self.pending_requests:
            return

        def done(value):
            if self.target != key:
                self.load_target()
            elif value.get("id") == key:
                self.selected(value)
            else:
                failed(ValueError("Mã cảnh báo không khớp. Hãy chọn lại."))

        def failed(exc):
            if self.target != key:
                self.load_target()
            else:
                self.description.setText(f"Chưa đọc được bằng chứng. {exc}")
                self.app.error(exc)

        if not self.request("detail", lambda: self.app.api.get("/api/alerts/" + key), done, failed):
            self.description.setText("Chưa thể tải. Chọn lại cảnh báo khi dịch vụ sẵn sàng.")

    def selected(self, value):
        self.review.show()
        self.current = value
        self.target = key = value["id"]
        automatic = value.get("origin") == "automatic_policy"
        origin = "Nhóm tự động" if automatic else "Đề nghị thủ công" if value.get("origin") == "manual_review" else "Chưa rõ nguồn"
        policy = (value.get("evidence") or {}).get("policy") or {}
        basis = value.get("basis")
        reason = ""
        if automatic and policy.get("minimum_samples") and basis in ("source_rows", "source_time"):
            span = (f"{number(policy.get('csv_row_window'))} dòng" if basis == "source_rows"
                    else f"{number(policy.get('source_time_window_seconds'))} giây theo thời gian gói")
            reason = f" · Từ {policy['minimum_samples']} mẫu cùng lớp trong {span}"
        priority = cell("severity", value["severity"])
        if automatic:
            if value.get("severity_overridden"):
                priority += " (thủ công) · Mặc định " + cell("severity", value.get("policy_severity"))
            else:
                priority += " (theo chính sách)"
        score = cell("prediction_score", value.get("prediction_score"))
        links = [r for r in value.get("linked_samples", []) if r["job_id"] == value.get("job_id")]
        valid = value.get("evidence_status") == "valid"
        self.evidence.clear()
        if valid:
            for record in links:
                self.evidence.addItem(f"Dòng / khung {record['source_row']}", record)
        if not self.evidence.count():
            self.evidence.addItem("Không có mẫu khả dụng", None)
        self.evidence.setEnabled(valid and bool(links))
        self.open_evidence.setEnabled(self.evidence.isEnabled())
        self.in_network.setEnabled(bool(value.get("network_packets")))
        retained = value.get("retained_evidence")
        note = " · Hiện 100 mẫu đầu" if retained and retained > len(links) else ""
        extra = "Có bằng chứng mới sau lần xử lý. " if value.get("new_activity_after_review") else ""
        job_id = value.get("job_id") or "—"
        self.description.setToolTip("Mã phiên " + job_id + "\nĐiểm phân loại chưa hiệu chỉnh. Cần kiểm chứng trước khi kết luận.")
        self.description.setText(wrap_long_words(
            f"{cell('title', value['title'])} · {MODES.get(value['mode'], value['mode'])} · Phiên {job_id[:8]} · {value.get('filename') or '—'}\n"
            f"{origin}{reason} · Ưu tiên {priority} · Điểm trung bình {score}\n"
            f"{extra}Dòng / khung {value.get('first_source_row', '—')}–{value.get('last_source_row', '—')} · "
            f"Bằng chứng {cell('evidence_status', value.get('evidence_status')).lower()} · Còn {number(retained)}/{number(value['sample_count'])} mẫu{note}"
        ))
        self.detail.set(value)
        # The service's automatic notice is not a user-authored note. An omitted
        # PATCH field preserves it on the server until someone enters a real note.
        saved_note = value.get("note") or ""
        if automatic and saved_note == AUTO_NOTE:
            saved_note = ""
        self.original = (value["status"], value["severity"] if not automatic or value.get("severity_overridden") else "policy", saved_note)
        state, severity, note = self.drafts.get(key, self.original)
        self.override.model().item(0).setEnabled(automatic)
        self.next_status.model().item(0).setEnabled(value["status"] != "resolved")
        select_value(self.next_status, state)
        select_value(self.override, severity)
        self.note.setText(note)
        for control in (self.next_status, self.override, self.note):
            control.setEnabled(True)
        self.save_button.setEnabled(self.saving is None)

    def open_network(self):
        if self.current and self.current.get("network_packets"):
            self.app.pages["network"].open_session(self.current["job_id"], "events")

    def explain(self):
        if self.current and self.open_evidence.isEnabled():
            inspect(self, self.evidence.currentData(), current=self.evidence.currentData)

    def save(self):
        if not self.current or self.saving is not None or self.current["id"] != self.target:
            return
        key = self.current["id"]
        state, priority, note = snapshot = self.form()
        body = {"status": state, "reviewed_sample_count": self.current["sample_count"]}
        if priority == "policy":
            body["use_policy_severity"] = True
        else:
            body["severity"] = priority
        if note.strip():
            body["note"] = note.strip()
        elif self.original[2]:
            self.app.notify("Ghi chú đã lưu không thể xóa trắng. Nhập nội dung thay thế.", True)
            return
        self.saving = key
        self.save_button.setEnabled(False)
        self.remember()

        def finish():
            self.saving = None
            self.save_button.setEnabled(bool(self.current))

        def failed(exc):
            finish()
            self.app.error(exc)

        def saved(value):
            if value.get("id") != key:
                failed(ValueError("Dịch vụ trả sai mã cảnh báo. Hãy kiểm tra trước khi thử lại."))
                return
            finish()
            if self.drafts.get(key) == snapshot:
                self.drafts.pop(key, None)
            if self.current and self.target == key:
                if self.form() != snapshot:
                    self.drafts[key] = self.form()
                self.selected(value)
            self.app.notify("Đã lưu cảnh báo " + key[:8] + ".")
            self.refresh()
            self.app.pages["dashboard"].refresh()

        if not self.request("save", lambda: self.app.api.request("PATCH", "/api/alerts/" + key, body), saved, failed):
            failed(RuntimeError("Dịch vụ đang bận. Ghi chú được giữ lại."))


PAGES = [
    ("dashboard", "Tổng quan", Dashboard),
    ("analysis", "Phân tích tệp", Analysis),
    ("live", "Giám sát mạng", Monitoring),
    ("network", "Lưu lượng mạng", Network),
    ("history", "Lịch sử dự đoán", History),
    ("alerts", "Cảnh báo", Alerts),
    ("reports", "Báo cáo", Reports),
    ("model", "Mô hình AI", Model),
    ("settings", "Cài đặt", Settings),
]
