"""Native SOC workspaces over the shared loopback API."""

import json
from datetime import datetime, time, timezone

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QBoxLayout,
    QComboBox,
    QDoubleSpinBox,
    QLineEdit,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from backend.app.config import DEMO_CSV, MIB
from backend.app.config import PROJECT_ROOT as ROOT
from backend.app.services.report_summary import report_identity

from .design import (
    Card,
    Chart,
    DataTable,
    Details,
    FittedImage,
    Metrics,
    ResultsTable,
    button,
    combo,
    field,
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
    TableEditor,
    row,
    save_file,
    select_value,
    technical,
)
from .wireless import Monitoring
from .net_settings import DetectorSettings
from .network import Network, Traffic, constrained, plain, summary_text

MODES_OPTIONS = [
    ("Tất cả nguồn", None),
    ("File Offline", "offline"),
    ("Phát lại", "replay"),
    ("Thu trực tiếp", "live"),
]
SEVERITIES = [("Thấp", "low"), ("Trung bình", "medium"), ("Cao", "high")]
CLASS_HELP = "\n\n".join(CLASS_FULL[key] + ": " + value for key, value in CLASS_DESCRIPTIONS.items())


class Dashboard(Page):
    def __init__(self, app):
        super().__init__(
            app,
            "dashboard",
            "Tổng quan an ninh",
            "AI tìm dấu hiệu bất thường trong dữ liệu Wi-Fi. Mở ứng dụng sẽ không tự thu dữ liệu từ mạng của bạn.",
        )
        start = Card("Thao tác nhanh")
        self.example = button("Thử với file mẫu", self.try_example, "play", "primary")
        self.example.setVisible(DEMO_CSV.is_file())
        self.example.setToolTip("Phân tích file AWID có nhãn gốc để đối chiếu dự đoán.")
        start.box.addLayout(
            row(
                self.example,
                button("Chọn file của tôi", self.open_file, "folder"),
                button("Giám sát trực tiếp", lambda: app.navigate("live"), "live"),
            )
        )
        self.box.addWidget(start)
        self.network_card = Card("Phiên mạng gần nhất")
        self.network_job = None
        self.network_label = plain()
        self.network_totals = plain("", None)
        self.network_chart = Traffic()
        self.network_events = plain()
        self.network_card.box.addWidget(self.network_label)
        self.network_card.box.addWidget(self.network_totals)
        self.network_card.box.addWidget(self.network_chart)
        self.network_card.box.addWidget(self.network_events)
        self.network_card.box.addLayout(row(
            button("Mở phiên mạng", lambda: app.pages["network"].open_session(self.network_job), "network"),
            button("Xem DNS", lambda: app.pages["network"].open_session(self.network_job, "dns")),
            button("Nhóm sự kiện", lambda: app.pages["network"].open_session(self.network_job, "incidents")),
        ))
        self.network_card.hide()
        self.box.addWidget(self.network_card)
        self.saved_title = text("Kết quả đã lưu", "section")
        self.saved_title.setToolTip("Tổng hợp các phiên đã lưu, gồm cả file mẫu.")
        self.box.addWidget(self.saved_title)
        self.metrics = Metrics(
            ["Mẫu đã phân tích", "Lần hoàn tất", "AI đánh dấu", "Cảnh báo cần xem"],
            notes=[
                "Dòng dữ liệu hoặc gói tin",
                "Gồm cả các lần chạy lại",
                "Số mẫu có dấu hiệu lạ",
                "Có thể gộp nhiều mẫu",
            ],
        )
        self.box.addWidget(self.metrics)
        timeline = Card("Hoạt động phân tích", "Số mẫu theo thời điểm hoàn tất phiên · tối đa 300 phiên")
        self.timeline = Chart("bars", "Chưa có phiên phân tích hoàn tất.")
        self.timeline.setAccessibleName("Mẫu theo phiên")
        self.timeline.setMinimumHeight(220)
        timeline.box.addWidget(self.timeline, 1)
        classes = Card("Phân bố dự đoán", "Tổng hợp từ kết quả đã lưu, tách biệt với xác nhận tấn công")
        self.classes = Chart("donut", "Chưa có dữ liệu phân loại")
        classes.box.addWidget(self.classes, 1)
        self.graphs = self.add_split(timeline, classes)
        self.graphs.setSizes([460, 540])
        recent = QWidget()
        self.recent_layout = QBoxLayout(QBoxLayout.Direction.TopToBottom, recent)
        self.recent_layout.setContentsMargins(0, 0, 0, 0)
        self.recent_layout.setSpacing(14)
        self.jobs = self.recent_table(
            "Phiên gần đây", SESSION_COLUMNS, "Chưa có phiên phân tích.", "status",
            button("Mở phiên đã chọn", lambda: self.open_job(self.jobs.current()), "analysis"),
        )
        self.jobs.table.doubleClicked.connect(lambda: self.open_job(self.jobs.current()))
        self.alerts = self.recent_table(
            "Cảnh báo gần đây",
            [
                ("title", "Sự kiện", 115, 4),
                ("filename", "Tên file", 212, 11),
                ("ssid", "Tên Wi-Fi", 132, 6),
                ("detected_date", "Ngày", 105, 1),
                ("detected_time", "Giờ", 85, 1),
                ("severity", "Mức độ", 100, 1),
                ("status", "Xử lý", 120, 2),
            ],
            "Chưa có cảnh báo cần xem.", "predicted_label",
            button("Xem tất cả cảnh báo", lambda: app.navigate("alerts"), "chevron"),
        )
        self.box.addWidget(recent)
        self.saved_widgets = (self.saved_title, self.metrics, recent)
        for widget in (*self.saved_widgets, self.graphs):
            widget.hide()
        self.finish()

    def recent_table(self, title, columns, empty, color_by, action):
        card = Card()
        table = ResultsTable(columns, empty, self.viewport(), color_by=color_by, visible_rows=6)
        table.search.setPlaceholderText("Tìm trong bảng…")
        table.search.setToolTip("Lọc các dòng trong bảng này.")
        table.search.setMaximumWidth(240)
        table.search.setMinimumWidth(70)
        heading = row(text(title, "section"))
        heading.addStretch()
        heading.addWidget(table.search)
        heading.addWidget(action)
        card.box.addLayout(heading)
        card.box.addWidget(table)
        self.recent_layout.addWidget(card)
        return table

    def resizeEvent(self, event):
        super().resizeEvent(event)
        # Only share a row when both tables have room for their readable column widths.
        if hasattr(self, "recent_layout"):
            minimum = max(sum(col[2] for col in grid.columns) for grid in (self.jobs, self.alerts))
            scale = max(1, self.font().pixelSize() / 13)
            wide = self.viewport().width() >= 2 * (minimum + 95) * scale + 160
            self.recent_layout.setDirection(QBoxLayout.Direction.LeftToRight if wide else QBoxLayout.Direction.TopToBottom)

    def try_example(self):
        self.app.navigate("analysis")
        self.app.pages["analysis"].try_example()

    def open_file(self):
        self.app.navigate("analysis")
        self.app.pages["analysis"].choose()

    def load_network(self):
        api = self.app.api
        listing = api.get("/api/analysis/jobs", limit=200, session_list="true", status="complete")
        job = next((j for j in listing["items"] if j.get("analysis_mode") in ("network", "hybrid")), None)
        if not job:
            job = next((j for j in listing["items"] if j.get("network_packets")), None)
        if job:
            path = "/api/jobs/" + job["id"] + "/network"
            return job, api.get(path)["summary"], api.get(path + "/incidents", limit=3)["items"], api.get("/api/network/model")
        return None

    def show_network(self, snapshot):
        self.network_card.setVisible(bool(snapshot))
        if snapshot:
            job, data, incidents, model = snapshot
            self.network_job = job["id"]
            self.network_label.setText((job.get("name") or job["filename"]) + " / AI mạng — " + model["message"])
            self.network_totals.setText(summary_text(data))
            self.network_chart.show_data(data)
            self.network_events.setText("\n".join(e["title"] for e in incidents) or "Chưa có sự kiện liên quan được nhóm.")

    def refresh(self):
        self.request("network", self.load_network, self.show_network)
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
        self.metrics.set(
            [
                stats.get(k)
                for k in ("samples", "completed_sessions", "threat_predictions", "alerts_requiring_attention")
            ]
        )
        has_data = bool(
            jobs["items"] or alerts["items"] or stats.get("completed_sessions") or stats.get("current_stream")
        )
        for widget in self.saved_widgets:
            widget.setVisible(has_data)
        points = stats.get("timeline") or []
        self.graphs.setVisible(bool(stats.get("completed_sessions") or points))
        self.timeline.set([x["samples"] for x in points], [x["timestamp"] or "" for x in points])
        counts = stats.get("class_counts") or {}
        self.classes.set([counts.get(k, 0) for k in CLASSES], list(CLASSES.values()))
        self.jobs.set([display_session(item) for item in jobs["items"][:6]])
        self.alerts.set([display_detection(item) for item in alerts["items"][:6]])

    def open_job(self, job):
        if job:
            self.app.pages["analysis"].choose_job(job["id"])
            self.app.navigate("analysis")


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
    return dict(item, ssid=item.get("ssid") or "Không xác định",
                detected_time=stamp.strftime("%H:%M:%S") if stamp else "—",
                detected_date=stamp.strftime("%d/%m/%Y") if stamp else "—")


class ResultsPage(PaginatedPage):
    def init_filters(self, placeholder):
        self.filters = {"by_detection": "true"} if self.name == "alerts" else {}
        self.query = QLineEdit()
        self.query.setPlaceholderText(placeholder)
        self.query.setMaxLength(128)
        self.mode = combo(MODES_OPTIONS)
        self.search_timer = self.debounce(self.query, self.apply)

    def add_date_filters(self, card):
        self.from_time = QLineEdit()
        self.to_time = QLineEdit()
        for edit, label in ((self.from_time, "Từ"), (self.to_time, "Đến")):
            edit.setPlaceholderText(label + " · dd/MM/yyyy HH:mm:ss")
            edit.setToolTip("Theo giờ máy. Có thể bỏ phần giờ hoặc giây, hoặc nhập ISO 8601 kèm múi giờ.")
            edit.setClearButtonEnabled(True)
            edit.returnPressed.connect(self.apply)
        self.order = combo([("Mới nhất", False), ("Cũ nhất", True)])
        self.order.currentIndexChanged.connect(self.apply)
        self.order.setToolTip("Sắp xếp toàn bộ kết quả theo thời gian phát hiện.")
        card.box.addLayout(row(self.from_time, self.to_time, self.order, button("Áp dụng bộ lọc", self.apply, "filter")))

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
        self.filters = dict(q=self.query.text(), mode=self.mode.currentData(), from_time=start, to_time=end,
                            ascending=str(self.order.currentData()).lower(), **self.filter_values())
        if self.name == "alerts":
            self.filters["by_detection"] = "true"
        header = self.table.table.horizontalHeader()
        section = header.sortIndicatorSection()
        if section < 0 or self.table.columns[section][0] not in ("detected_time", "detected_date"):
            section = self.date_column
        order = Qt.SortOrder.AscendingOrder if self.order.currentData() else Qt.SortOrder.DescendingOrder
        header.setSortIndicator(section, order)
        self.table.proxy.sort(-1)
        self.refresh()

    def sort_detection(self, section, order):
        if section < 0 or self.table.columns[section][0] not in ("detected_time", "detected_date"):
            return
        ascending = order == Qt.SortOrder.AscendingOrder
        self.table.proxy.sort(-1)
        if self.order.currentData() != ascending:
            select_value(self.order, ascending)

    def page_parameters(self):
        return dict(super().page_parameters(), **self.filters)

    def load_page(self, **params):
        return self.app.api.get("/api/" + self.name, **params)

    def add_results(self, card, columns, empty):
        self.box.setSpacing(14)
        card.box.setSpacing(10)
        columns[1:1] = [
            ("ssid", "Tên Wi-Fi", 123, 7),
            ("detected_time", "Giờ phát hiện", 100, 1),
            ("detected_date", "Ngày phát hiện", 113, 1),
        ]
        self.date_column = next(i for i, col in enumerate(columns) if col[0] == "detected_date")
        self.table = ResultsTable(columns, empty, self.viewport())
        header = self.table.table.horizontalHeader()
        header.sortIndicatorChanged.connect(self.sort_detection)
        header.setSortIndicator(self.date_column, Qt.SortOrder.DescendingOrder)
        header.setToolTip("Giờ và ngày phát hiện sắp xếp toàn bộ kết quả. Các cột khác sắp xếp trang hiện tại.")
        card.box.addWidget(self.table)
        self.pager(card.box, self.page)
        self.box.addWidget(card)
        self.displayed_offset = 0

    def received(self, value):
        if value["offset"] and value["offset"] >= value["total"]:
            self.offset = max(0, (value["total"] - 1) // value["limit"] * value["limit"])
            self.refresh()
            return
        self.table.set([display_detection(item) for item in value["items"]])
        if self.displayed_offset != value["offset"]:
            self.table.table.scrollToTop()
            self.displayed_offset = value["offset"]
        self.page_info(value)


class History(ResultsPage):
    def __init__(self, app):
        super().__init__(
            app,
            "history",
            "Lịch sử kết quả",
            "Tìm theo tên Wi-Fi hoặc file. Giờ phát hiện là lúc AI phân loại, theo giờ máy.",
        )
        self.box.addWidget(button("Lịch sử mạng và DNS", lambda: app.pages["network"].open_session(), "network"))
        self.init_filters("Tìm Wi-Fi, file, nhãn, mã phiên…")
        card = Card()
        self.category = combo(
            [("Tất cả nhóm", None)] + [(CLASSES[key], index) for index, key in enumerate(CLASSES)]
        )
        self.quality = combo(
            [
                ("Tất cả chất lượng", None),
                ("Đã phân loại", "predicted"),
                ("Cần kiểm tra thêm", "low_confidence"),
                ("Chưa đủ thông tin", "insufficient_data"),
            ]
        )
        self.category.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.category.setMinimumContentsLength(10)
        self.category.view().setMinimumWidth(180)
        self.category.setToolTip("\n".join(CLASS_FULL[key] for key in CLASS_DESCRIPTIONS))
        card.box.addLayout(row(self.query, self.mode, self.category, self.quality))
        self.add_date_filters(card)
        self.add_results(
            card,
            [
                ("filename", "Tên file", 160, 11),
                ("source_row", "Dòng / gói", 86, 2),
                ("mode", "Nguồn", 110, 2),
                ("predicted_label", "AI dự đoán", 108, 2),
                ("prediction_score", "Điểm AI", 80, 2),
                ("status", "Chất lượng", 148, 3),
            ],
            "Chưa có kết quả phù hợp với bộ lọc.",
        )
        review = Card(
            "Đề nghị kiểm tra một dòng",
            "Chọn một dòng, nhập tiêu đề và ghi chú để tạo một cảnh báo cần xem xét. Thao tác này không xác nhận đã xảy ra tấn công.",
        )
        self.detail = technical(review.box, "Bằng chứng dòng đã chọn", 180)
        self.table.selected.connect(self.detail.set)
        self.table.table.doubleClicked.connect(lambda: inspect(self, self.table.current()))
        review.box.addWidget(
            button("Giải thích AI và xem khung", lambda: inspect(self, self.table.current()), "model")
        )
        self.review_title = QLineEdit()
        self.review_title.setPlaceholderText("Tiêu đề cảnh báo")
        self.review_note = QLineEdit()
        self.review_note.setPlaceholderText("Bằng chứng và ghi chú bắt buộc")
        self.review_severity = combo(SEVERITIES)
        review.box.addLayout(row(self.review_title, self.review_severity))
        review.box.addWidget(self.review_note)
        review.box.addWidget(button("Tạo cảnh báo cần kiểm tra", self.create_review, "alerts"))
        self.box.addWidget(review)
        self.finish()

    def filter_values(self):
        return dict(
            class_id=self.category.currentData(),
            status=self.quality.currentData(),
        )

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
        self.request(
            "review",
            lambda: self.app.api.request("POST", "/api/alerts", body),
            lambda _: self.app.notify("Đã lưu. Mở trang Cảnh báo để xem lại."),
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
        self.box.addWidget(button("Cảnh báo đa tầng theo phiên", lambda: app.pages["network"].open_session(tab="events"), "network"))
        self.init_filters("Tìm Wi-Fi, sự kiện, file…")
        card = Card()
        self.severity = combo([("Tất cả mức độ", None)] + SEVERITIES)
        self.lifecycle = combo(
            [
                ("Tất cả trạng thái", None),
                ("Chưa xử lý", "open"),
                ("Đang xem xét", "investigating"),
                ("Đã xử lý", "resolved"),
            ]
        )
        card.box.addLayout(row(self.query, self.mode, self.severity, self.lifecycle))
        self.add_date_filters(card)
        self.add_results(
            card,
            [
                ("title", "Sự kiện", 84, 7),
                ("filename", "Tên file", 114, 11),
                ("severity", "Mức độ", 90, 2),
                ("status", "Xử lý", 108, 2),
                ("sample_count", "Số mẫu", 68, 1),
                ("mode", "Nguồn", 103, 2),
                ("evidence_status", "Bằng chứng", 122, 2),
            ],
            "Chưa có cảnh báo phù hợp.",
        )
        review = Card("Xử lý sự kiện")
        self.description = text("Chọn một cảnh báo để đọc bằng chứng.", "muted", True)
        review.box.addWidget(self.description)
        self.description.setTextFormat(Qt.TextFormat.PlainText)
        self.next_status = combo(
            [("Đang xem xét", "investigating"), ("Chưa xử lý", "open"), ("Đã xử lý", "resolved")]
        )
        self.override = combo([("Theo policy", "policy")] + SEVERITIES)
        review.box.addLayout(row(self.next_status, self.override))
        self.note = QLineEdit()
        self.note.setPlaceholderText("Ghi chú xử lý, tối đa 1.000 ký tự")
        self.note.setMaxLength(1000)
        review.box.addWidget(self.note)
        self.save_button = button("Lưu cập nhật", self.save, "check", "primary")
        self.save_button.setEnabled(False)
        review.box.addWidget(self.save_button)
        self.detail = technical(review.box, "Bằng chứng & khuyến nghị", 220)
        self.table.selected.connect(self.select)
        self.box.addWidget(review)
        self.finish()

    def filter_values(self):
        return dict(severity=self.severity.currentData(), status=self.lifecycle.currentData())

    def discard_sessions(self, keys):
        if self.current and self.current.get("job_id") in keys:
            self.current = None
            self.note.clear()
            self.detail.clear()
            self.description.setText("Chọn một cảnh báo để đọc bằng chứng.")
            self.save_button.setEnabled(False)
        self.refresh()

    def select(self, selected):
        self.request("detail", lambda: self.app.api.get("/api/alerts/" + selected["id"]), self.selected)

    def selected(self, value):
        previous = self.current
        self.current = value
        self.save_button.setEnabled(True)
        source = {
            "automatic_policy": "AI LightGBM · tổng hợp theo chính sách",
            "manual_review": "Người dùng tạo từ dự đoán AI",
        }.get(value.get("origin"), "Chưa rõ nguồn")
        score = cell("prediction_score", value.get("prediction_score"))
        self.description.setText(
            wrap_long_words(
                f"{cell('title', value['title'])} · {number(value['sample_count'])} mẫu · {MODES.get(value['mode'], value['mode'])} · {value.get('filename', '—')}\n"
                f"{source} · ID {value['id']}\n"
                f"Ưu tiên {cell('severity', value['severity'])} · điểm trung bình {score} · "
                f"dòng/khung {value.get('first_source_row', '—')}–{value.get('last_source_row', '—')} · {cell('evidence_status', value.get('evidence_status'))}\n"
                "Chưa xác minh tấn công. Điểm AI không đo mức rủi ro.\n"
                + "\n".join(value.get("recommendations", {}).get("actions", []))
            )
        )
        self.detail.set(value)
        if not previous or previous["id"] != value["id"]:
            select_value(self.next_status, value["status"])
            select_value(self.override, value["severity"] if value.get("severity_overridden") else "policy")
            self.note.setText(value.get("note") or "")

    def save(self):
        if not self.current:
            return
        body = {"status": self.next_status.currentData(), "reviewed_sample_count": self.current["sample_count"]}
        if self.override.currentData() == "policy":
            body["use_policy_severity"] = True
        else:
            body["severity"] = self.override.currentData()
        if self.note.text().strip():
            body["note"] = self.note.text().strip()
        key = self.current["id"]
        self.request(
            "save", lambda: self.app.api.request("PATCH", "/api/alerts/" + key, body), lambda _: self.saved()
        )

    def saved(self):
        self.current = None
        self.app.notify("Đã lưu trạng thái review.")
        self.refresh()


class Model(Page):
    def __init__(self, app):
        super().__init__(
            app,
            "model",
            "Mô hình AI",
            "Trang này giải thích cách AI hoạt động và kết quả trên bộ dữ liệu thử nghiệm. Để kiểm tra file của bạn, chọn Phân tích file.",
        )
        self.metrics = Metrics(
            ["Thuật toán", "Thông tin đầu vào", "Nhóm phân loại", "Luồng xử lý"],
            notes=[
                "Mô hình đang dùng",
                "Số trường AI có thể đọc",
                "Số nhãn AI có thể chọn",
                "Số luồng CPU dành cho AI",
            ],
        )
        self.box.addWidget(self.metrics)
        context = Card(
            "Mô hình Wi-Fi · AWID 2",
            "AI xem các thông tin như độ dài, loại gói, tần số và tín hiệu. Mỗi loại gói có thể thiếu một số trường.",
        )
        categories = text(" · ".join(CLASS_FULL.values()), "muted", True)
        categories.setToolTip(CLASS_HELP)
        context.box.addWidget(categories)
        self.status = text("Đang đọc thông tin AI…", "muted", True)
        context.box.addWidget(self.status)
        self.box.addWidget(context)
        model = Card("Mô hình mạng · luồng TCP/IP")
        self.network_state = plain("Đang kiểm tra mô hình mạng…")
        model.box.addWidget(self.network_state)
        self.network_meta = technical(model.box, "Đặc trưng, ma trận nhầm lẫn và độ quan trọng", 300)
        self.box.addWidget(model)
        benchmark = Card(
            "Kết quả kiểm thử",
            "Precision cho biết trong các dòng AI chọn vào một nhóm, bao nhiêu phần trăm là đúng. Recall cho biết AI tìm được bao nhiêu phần trăm số dòng thực sự thuộc nhóm đó. F1 cân bằng hai chỉ số này.",
        )
        self.benchmark_status = text("", "muted", True)
        self.benchmark_status.hide()
        benchmark.box.addWidget(self.benchmark_status)
        self.benchmark = DataTable(
            [("label", "Nhóm"), ("precision", "Precision"), ("recall", "Recall"), ("f1", "F1")],
            empty="Chưa có báo cáo phù hợp với mô hình.",
            height=270,
            compact_empty=True,
        )
        benchmark.box.addWidget(self.benchmark)
        self.box.addWidget(benchmark)
        self.tabs = QTabWidget()
        self.box.addWidget(self.tabs)
        features = QWidget()
        fb = QVBoxLayout(features)
        self.query = QLineEdit()
        self.query.setPlaceholderText("Tìm tên cột hoặc trường Wi-Fi…")
        fb.addWidget(self.query)
        self.table = DataTable(
            [
                ("feature", "Cột model"),
                ("awid_index", "Vị trí AWID"),
                ("awid_field", "Thông tin AWID"),
                ("tshark_field", "Trường TShark"),
            ],
            height=330,
        )
        fb.addWidget(self.table)
        self.features = []
        self.query.textChanged.connect(self.filter)
        self.tabs.addTab(features, "Chi tiết đầu vào")
        visuals = QWidget()
        visuals_box = QVBoxLayout(visuals)
        figures = QTabWidget()
        visuals_box.addWidget(figures)
        for name, title in (
            ("confusion_matrix.png", "Ma trận phân loại"),
            ("feature_importance.png", "Thông tin đầu vào quan trọng"),
        ):
            label = FittedImage(ROOT / "saved_models" / name)
            figures.addTab(label, title)
        self.tabs.addTab(visuals, "Biểu đồ huấn luyện")
        self.detail = Details(260)
        self.tabs.addTab(self.detail, "Metadata & hash")
        self.finish()

    def model_status(self, data):
        self.network_state.setText(" / ".join(str(v) for v in (
            data.get("algorithm"), data.get("dataset"), data.get("version"), data.get("message")) if v))
        self.network_meta.set(data)

    def refresh(self):
        self.request("network", lambda: self.app.api.get("/api/network/model"), self.model_status)
        if not self.loaded:
            self.request(
                "refresh",
                lambda: (self.app.api.get("/api/model/info"), self.app.api.get("/api/model/insights")),
            )

    def received(self, value):
        info, insight = value
        for widget, value in zip(
            self.metrics.values,
            [info["algorithm"], info["schema"]["count"], len(info["classes"]), info["runtime_cpu_threads"]],
        ):
            widget.setText(str(value))
            widget.setStyleSheet("font-size:23px")
        recorded = info.get("recorded_training_metadata") or {}
        accuracy = recorded.get("last_accuracy")
        f1 = recorded.get("last_macro_f1")
        self.status.setText(
            f"Accuracy {accuracy:.2%} · Macro-F1 {f1:.2%}\nChưa kiểm chứng hiệu quả trên mạng độc lập."
            if accuracy is not None and f1 is not None
            else "AI xử lý trên máy. Chưa có đánh giá mạng độc lập."
        )
        # The model metadata is immutable for this window. Index it once per load.
        self.features = [
            (item, json.dumps(item, ensure_ascii=False).casefold()) for item in insight["features"]
        ]
        self.filter()
        self.detail.set(info)
        self.load_benchmark(info)
        self.loaded = True

    def load_benchmark(self, info):
        candidates = sorted((ROOT / "work/awid-test-search").glob("*/evaluation.json"), reverse=True)[:5]
        for path in candidates:
            try:
                if path.stat().st_size > 128 * 1024:
                    continue
                value = json.loads(path.read_text(encoding="utf-8"))
                if (
                    value.get("status") != "evaluated"
                    or value.get("scope") != "awid-test"
                    or value.get("artifact_sha256_after") != info["checksums"]
                ):
                    continue
                metrics = value["metrics"]
                rows = metrics["per_class"]
                if len(rows) != 4:
                    continue
                self.benchmark.set(rows)
                self.benchmark_status.show()
                self.benchmark_status.setText(
                    f"Bản sao AWID Test · {number(metrics['evaluated_rows'])} dòng · Tỷ lệ đoán đúng {metrics['accuracy']:.2%} · Macro-F1 {metrics['macro_f1']:.2%}\nChưa xác minh độc lập nguồn dữ liệu và mức trùng với tập huấn luyện."
                )
                self.benchmark_status.setToolTip(str(path))
                return
            except (OSError, ValueError, KeyError, TypeError):
                continue

    def filter(self):
        term = self.query.text().casefold()
        self.table.set([item for item, searchable in self.features if term in searchable])


class Reports(PaginatedPage):
    def __init__(self, app):
        super().__init__(
            app,
            "reports",
            "Báo cáo",
            "Xuất kết quả đã hoàn tất thành CSV, XLSX hoặc PDF. Nguồn dữ liệu và phạm vi giữ lại luôn được ghi rõ.",
        )
        self.pending_job = None
        self.job_choices = []
        self.job_modes = {}
        self.no_vectors = set()
        self.export_attempt = None
        self.report_rows = []
        form = Card("Tạo báo cáo")
        self.job = constrained(combo([]))
        self.scope = combo(
            [
                ("Tóm tắt kết quả", "summary"),
                ("Chi tiết kỹ thuật", "retained_detections"),
                ("Cảnh báo chi tiết", "threat_events"),
            ]
        )
        self.format = combo([("CSV báo cáo", "csv"), ("PDF phân tích", "pdf"), ("Excel (XLSX)", "xlsx"),
                             ("CSV dữ liệu phân tích", "analysis")])
        form.box.addWidget(self.job)
        form.box.addLayout(row(self.scope, self.format))
        self.reimport = plain("Xuất 75 đặc trưng AWID 2 để phân tích lại trong Phân tích file. Chỉ dùng cho dữ liệu Wi-Fi tương thích.")
        self.reimport.hide()
        form.box.addWidget(self.reimport)
        self.format.currentIndexChanged.connect(self.format_changed)
        self.job.currentIndexChanged.connect(self.format_changed)
        self.scope.setToolTip("Bản tóm tắt gồm số mẫu và phân loại. Bản chi tiết gồm dữ liệu từng dòng.")
        self.capability = text("Đang kiểm tra khả năng xuất…", "muted")
        form.box.addWidget(self.capability)
        self.create_button = button("Tạo báo cáo", self.create, "reports", "primary")
        form.box.addWidget(self.create_button, 0, Qt.AlignmentFlag.AlignRight)
        self.box.addWidget(form)
        listing = Card("Báo cáo đã tạo")
        self.table = ResultsTable(
            [
                ("filename", "Tên báo cáo", 222, 12),
                ("ssid", "Tên Wi-Fi", 128, 6),
                ("format", "Định dạng", 95, 1),
                ("report_content", "Nội dung", 181, 4),
                ("status", "Trạng thái", 110, 2),
                ("created_date", "Ngày tạo", 104, 1),
                ("created_time", "Giờ tạo", 86, 1),
            ],
            "Chưa có báo cáo.", self.viewport(), color_by="status", visible_rows=12,
        )
        self.table.search.setPlaceholderText("Tìm báo cáo, Wi-Fi, định dạng hoặc ngày tạo…")
        listing.box.addWidget(self.table)
        self.download_button = button("Lưu file về máy", self.download, "download", "primary")
        self.editor = TableEditor(self.table, self.delete, normal_controls=(self.download_button,))
        self.editor.edit.clicked.connect(self.update_actions)
        self.editor.cancel.clicked.connect(self.update_actions)
        actions = row(self.download_button, self.editor)
        actions.addStretch()
        self.pager(actions, self.page)
        listing.box.addLayout(actions)
        self.table.table.selectionModel().selectionChanged.connect(self.update_actions)
        self.update_actions()
        self.box.addWidget(listing)
        self.finish()

    def discard_sessions(self, keys):
        if self.pending_job in keys:
            self.pending_job = None
        if self.export_attempt and self.export_attempt.get("job_id") in keys:
            self.export_attempt = None
        if self.editor.editing:
            self.editor.set_editing(False)
        self.refresh()

    def select_job(self, key):
        self.pending_job = key
        self.refresh()

    def format_changed(self):
        pdf = self.format.currentData() == "pdf"
        if pdf:
            select_value(self.scope, "threat_events")
        analysis = self.format.currentData() == "analysis"
        if analysis:
            select_value(self.scope, "retained_detections")
        self.reimport.setVisible(analysis)
        self.scope.setItemText(1, "75 đặc trưng AWID 2" if analysis else "Chi tiết kỹ thuật")
        self.scope.setItemText(2, "Phân tích an toàn mạng" if pdf else "Cảnh báo chi tiết")
        self.scope.setEnabled(not (pdf or analysis))
        self.update_actions()

    def load_page(self, **params):
        api = self.app.api
        return (
            api.get("/api/reports", **params),
            api.get("/api/analysis/jobs", status="complete", session_list="true", limit=200),
            api.get("/api/reports/capabilities"),
        )

    def received(self, value):
        reports, jobs, capabilities = value
        if reports["offset"] and reports["offset"] >= reports["total"]:
            self.offset = max(0, (reports["total"] - 1) // reports["limit"] * reports["limit"])
            self.refresh()
            return
        self.report_rows = reports["items"]
        self.job_modes = {item["id"]:item.get("analysis_mode") for item in jobs["items"]}
        self.no_vectors = {item["id"] for item in jobs["items"] if not item.get("has_vectors", True)}
        self.show_reports()
        self.page_info(reports)
        choices = [
            (item["id"], item.get("name") or item["filename"], item.get("samples", 0), item.get("ssid"))
            for item in jobs["items"]
        ]
        if choices != self.job_choices or self.pending_job:
            selected = self.pending_job or self.job.currentData()
            if choices != self.job_choices:
                self.job.clear()
                for key, filename, samples, _ in choices:
                    self.job.addItem(f"{filename} · {number(samples)} mẫu", key)
                self.job_choices = choices
            self.job.setCurrentIndex(max(0, self.job.findData(selected)) if choices else -1)
            self.pending_job = None
        self.update_actions()
        self.capability.setText("Không thể xuất PDF do thiếu thư viện hoặc phông chữ.")
        self.capability.setVisible(not capabilities.get("pdf"))
        self.format.model().item(1).setEnabled(bool(capabilities.get("pdf")))
        self.format.model().item(2).setEnabled(bool(capabilities.get("xlsx")))

    def creating(self):
        return bool(self.export_attempt and self.export_attempt["status"] == "building")

    def show_reports(self):
        rows = self.report_rows
        if self.export_attempt:
            rows = [self.export_attempt, *rows]
        self.table.set([{**item, **report_identity(item)} for item in rows])
        self.update_actions()

    def update_actions(self):
        item = self.table.current()
        self.download_button.setEnabled(item.get("status") == "ready")
        self.editor.edit.setEnabled(bool(self.table.model.rows) and not self.creating())
        key = self.job.currentData()
        network_only = self.job_modes.get(key) in ("network", "insufficient")
        unavailable = self.format.currentData() == "analysis" and (network_only or key in self.no_vectors)
        self.reimport.setText(
            "Phiên TCP/IP không có đặc trưng AWID 2. Chọn CSV báo cáo để xuất lưu lượng mạng."
            if network_only else
            "Phiên chưa lưu vector AWID 2. Phân tích lại tệp nguồn để tạo CSV dữ liệu."
            if unavailable else
            "Xuất 75 đặc trưng AWID 2 để phân tích lại trong Phân tích file. Chỉ dùng cho dữ liệu Wi-Fi tương thích."
        )
        self.create_button.setEnabled(bool(self.job.currentData()) and not unavailable
                                      and not self.creating() and not self.editor.editing)

    def create(self):
        if not self.job.currentData():
            self.app.error(ValueError("Chọn phiên đã phân tích hoàn tất."))
            return
        body = {
            "job_id": self.job.currentData(),
            "scope": self.scope.currentData(),
            "format": self.format.currentData(),
        }
        if body["format"] == "analysis":
            body.update(scope="retained_detections", format="csv", layout="analysis")
        elif body["scope"] == "summary":
            body.update(scope="retained_detections", layout="summary")
        if self.creating():
            return
        attempt = dict(body, id="pending", created_at=datetime.now().astimezone().isoformat(),
                       ssid=self.job_choices[self.job.currentIndex()][3], status="building",
                       metadata={"layout": body.get("layout", "technical"), "analysis_version": 2})

        def created(report):
            self.export_attempt = None
            previous = self.report_rows if not self.offset else []
            self.report_rows = [report, *previous][:self.app.page_size]
            self.offset = 0
            self.table.search.clear()
            self.show_reports()
            self.update_actions()
            self.app.notify("Đã tạo báo cáo " + report_identity(report)["filename"])
            self.refresh()

        def failed(exc):
            attempt["status"] = "failed"
            self.update_actions()
            self.show_reports()
            self.app.error(RuntimeError(f"Không thể tạo báo cáo. {exc}"))

        self.export_attempt = attempt
        self.create_button.setEnabled(False)
        self.table.search.clear()
        self.show_reports()
        if not self.app.work("reports:create", lambda: self.app.api.request("POST", "/api/reports", body),
                             created, failed):
            failed("Dịch vụ chưa sẵn sàng.")

    def download(self):
        item = self.table.current()
        if item.get("status") != "ready":
            self.app.error(ValueError("Chọn báo cáo đã sẵn sàng để lưu."))
            return
        try:
            path = save_file(self, item["filename"])
        except (OSError, ValueError) as exc:
            self.app.error(exc)
            return
        if path:
            self.request(
                "download",
                lambda: self.app.api.download(item["id"], path),
                lambda result: self.app.notify("Đã lưu báo cáo tại " + result["path"]),
            )

    def delete(self, keys):
        extra = ("pending",) if self.export_attempt and not self.creating() else ()
        self.delete_items(keys, endpoint="/api/reports", noun="báo cáo", finished=self.deleted, extra=extra)

    def deleted(self, removed):
        if "pending" in removed:
            self.export_attempt = None
        self.refresh()


class Settings(Page):
    def __init__(self, app):
        super().__init__(
            app,
            "settings",
            "Cài đặt",
            "Bạn có thể đổi cỡ chữ và màu giao diện. Nếu mới sử dụng, hãy giữ các cài đặt xử lý mặc định.",
        )
        appearance = Card("Giao diện")
        self.theme = combo([("Tối · Midnight SOC", "dark"), ("Sáng · Slate", "light")])
        select_value(self.theme, app.theme_name)
        self.font = QSpinBox()
        self.font.setRange(12, 16)
        self.font.setValue(app.font_size)
        field(appearance.box, "Chế độ hiển thị", self.theme)
        field(appearance.box, "Cỡ chữ giao diện", self.font)
        appearance.box.addStretch()
        appearance.box.addWidget(button("Áp dụng giao diện", self.appearance, "sun", "primary"))
        inference = Card(
            "Xử lý và hiển thị",
            "Điểm dưới ngưỡng sẽ được đánh dấu để kiểm tra thêm. Nhãn AI giữ nguyên. Chờ phân tích xong trước khi lưu.",
        )
        self.threshold = QDoubleSpinBox()
        self.threshold.setRange(0, 1)
        self.threshold.setDecimals(2)
        self.threshold.setSingleStep(0.05)
        self.batch = combo([(str(x), x) for x in (32, 64, 128, 256, 512)])
        self.page_size = QSpinBox()
        self.page_size.setRange(1, 200)
        field(inference.box, "Ngưỡng đánh dấu điểm thấp", self.threshold)
        field(inference.box, "Số mẫu xử lý cùng lúc", self.batch)
        field(inference.box, "Số dòng mỗi trang", self.page_size)
        inference.box.addWidget(button("Lưu cấu hình xử lý", self.save, "check", "primary"))
        self.add_split(appearance, inference)
        self.network_settings = DetectorSettings(self)
        self.box.addWidget(self.network_settings)
        resources = Card(
            "Tài nguyên và lưu trữ",
            "Khi hết dung lượng cho phép, ứng dụng có thể từ chối lưu bản ghi hoặc báo cáo mới.",
        )
        self.resource_text = text("Đang đọc trạng thái…", "muted", True)
        resources.box.addWidget(self.resource_text)
        self.info = technical(resources.box, "Giới hạn kỹ thuật", 240)
        self.box.addWidget(resources)
        self.finish()

    def refresh(self):
        self.network_settings.load()
        if not self.loaded:
            self.request("refresh", lambda: self.app.api.get("/api/settings"))
        self.update_health()

    def received(self, value):
        settings = value["settings"]
        self.threshold.setValue(settings["confidence_threshold"])
        select_value(self.batch, settings["batch_size"])
        self.page_size.setValue(settings["page_size"])
        self.app.page_size = settings["page_size"]
        self.app.limits = value["read_only_limits"]
        self.info.set(value["read_only_limits"])
        self.loaded = True
        self.update_health()

    def appearance(self):
        self.app.font_size = self.font.value()
        self.app.apply_theme(self.theme.currentData(), save=True)
        self.app.notify("Đã lưu giao diện.")

    def update_health(self):
        health = getattr(self.app, "health", {}) or {}
        database = health.get("database") or {}
        storage = health.get("storage") or {}
        limits = self.app.limits
        if not limits:
            self.resource_text.setText("Đang đọc giới hạn lưu trữ…")
            return
        mib = lambda key: f"{limits[key] / MIB:g}"
        self.resource_text.setText(
            f"SQLite: {database.get('bytes', 0) / MIB:.2f} / {mib('database_bytes_including_wal_shm')} MiB\n"
            f"Capture: {storage.get('capture_bytes', 0) / MIB:.2f} / {mib('capture_bytes')} MiB · "
            f"báo cáo: {storage.get('report_bytes', 0) / MIB:.2f} / {mib('report_bytes')} MiB\n"
            f"Upload CSV tối đa {mib('csv_upload_bytes')} MiB · capture {mib('capture_upload_bytes')} MiB\n"
            f"{limits['analysis_workers']} worker · {limits['inference_cpu_threads']} luồng inference"
        )

    def save(self):
        body = {
            "confidence_threshold": self.threshold.value(),
            "batch_size": self.batch.currentData(),
            "page_size": self.page_size.value(),
            "theme": self.app.theme_name,
        }
        self.request("save", lambda: self.app.api.request("PUT", "/api/settings", body), self.saved)

    def saved(self, value):
        self.app.page_size = value["settings"]["page_size"]
        self.app.notify("Đã lưu cấu hình xử lý.")
        self.loaded = False
        self.refresh()


PAGES = [
    ("dashboard", "Tổng quan", Dashboard),
    ("analysis", "Phân tích file", Analysis),
    ("live", "Giám sát mạng", Monitoring),
    ("network", "Phân tích mạng", Network),
    ("alerts", "Cảnh báo", Alerts),
    ("history", "Lịch sử kết quả", History),
    ("model", "Mô hình AI", Model),
    ("reports", "Báo cáo", Reports),
    ("settings", "Cài đặt", Settings),
]
