"""Eight native SOC workspaces over the unchanged loopback API."""

import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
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

from .design import (
    Card,
    Chart,
    DataTable,
    Details,
    FittedImage,
    Metrics,
    PacketRateChart,
    ResultsTable,
    button,
    combo,
    field,
    text,
    wrap_long_words,
)
from .inspection import Analysis, inspect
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
    confirm,
    row,
    save_file,
    select_value,
    technical,
)
from .wireless import Monitoring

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
            "Kiểm tra dữ liệu Wi-Fi",
            "AI tìm dấu hiệu bất thường trong dữ liệu Wi-Fi. Mở ứng dụng sẽ không tự thu dữ liệu từ mạng của bạn.",
        )
        start = Card("Bạn muốn bắt đầu từ đâu?")
        self.example = button("Thử với file mẫu", self.try_example, "play", "primary")
        self.example.setVisible(DEMO_CSV.is_file())
        start.box.addWidget(
            text(
                "Lần đầu sử dụng? Thử file mẫu có sẵn đáp án để xem AI phân loại đúng và bỏ sót những dòng nào."
                if DEMO_CSV.is_file()
                else "Chọn bảng dữ liệu AWID hoặc bản ghi Wi-Fi của bạn.",
                "muted",
                True,
            )
        )
        start.box.addLayout(
            row(
                self.example,
                button("Chọn file của tôi", self.open_file, "folder"),
                button("Giám sát trực tiếp", lambda: app.navigate("live"), "live"),
            )
        )
        self.box.addWidget(start)
        self.saved_title = text("Kết quả đã lưu", "section")
        self.saved_note = text(
            "Số liệu dưới đây gộp các lần phân tích, kể cả file mẫu đã chạy. Chúng không cho biết Wi-Fi hiện tại có bị tấn công hay không.",
            "muted",
            True,
        )
        self.box.addWidget(self.saved_title)
        self.box.addWidget(self.saved_note)
        self.welcome = Card("Cách đọc kết quả")
        self.welcome.box.addWidget(
            text("1.  Mỗi dòng là một mẫu dữ liệu Wi-Fi. AI sẽ thử phân loại từng dòng.", None, True)
        )
        self.welcome.box.addWidget(
            text("2.  Nếu file có đáp án, ứng dụng sẽ chỉ ra những dòng AI đoán sai hoặc bỏ sót.", None, True)
        )
        self.welcome.box.addWidget(
            text(
                "3.  Nhấp đúp một dòng để xem giải thích. Cần kiểm tra thêm trước khi kết luận có tấn công.",
                None,
                True,
            )
        )
        self.box.addWidget(self.welcome)
        self.welcome.hide()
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
        self.timeline = Chart(
            "bars", "Chưa có phiên phân tích hoàn tất.\nBắt đầu bằng một file PCAP hoặc CSV của bạn."
        )
        classes = Card("Phân bố dự đoán", "Tổng hợp từ kết quả đã lưu, tách biệt với xác nhận tấn công")
        self.classes = Chart("donut", "Chưa có dữ liệu phân loại")
        classes.box.addWidget(self.classes)
        self.classes.setToolTip(CLASS_HELP)
        graphs = QTabWidget()
        graphs.addTab(self.timeline, "Mẫu theo phiên")
        self.rate = PacketRateChart(
            "Chưa có số đo gói/giây. Số đo chỉ xuất hiện khi Live hoặc Replay hoạt động.", timestamps=True
        )
        graphs.addTab(self.rate, "Lưu lượng quan sát")
        timeline.box.addWidget(graphs)
        self.graphs = self.add_split(timeline, classes)
        jobs = Card("Phiên gần đây")
        self.jobs = DataTable(
            [
                ("filename", "Nguồn dữ liệu"),
                ("mode", "Nguồn"),
                ("status", "Trạng thái"),
                ("summary.samples", "Số mẫu"),
            ],
            height=240,
        )
        jobs.box.addWidget(self.jobs)
        self.jobs.table.doubleClicked.connect(lambda: self.open_job(self.jobs.current()))
        jobs.box.addWidget(button("Mở phiên đã chọn", lambda: self.open_job(self.jobs.current()), "analysis"))
        alerts = Card("Cảnh báo gần đây")
        self.alerts = DataTable(
            [("title", "Sự kiện"), ("filename", "Dữ liệu"), ("severity", "Mức độ"), ("status", "Xử lý")],
            empty="Chưa có cảnh báo cần xem.",
            height=240,
        )
        alerts.box.addWidget(self.alerts)
        alerts.box.addWidget(button("Xem tất cả cảnh báo", lambda: app.navigate("alerts"), "chevron"))
        recent = self.add_split(jobs, alerts)
        self.saved_widgets = (self.saved_title, self.saved_note, self.metrics, recent)
        for widget in (*self.saved_widgets, self.graphs):
            widget.hide()
        self.finish()

    def try_example(self):
        self.app.navigate("analysis")
        self.app.pages["analysis"].try_example()

    def open_file(self):
        self.app.navigate("analysis")
        self.app.pages["analysis"].choose()

    def refresh(self):
        self.request(
            "refresh",
            lambda: (
                self.app.api.get("/api/dashboard/stats"),
                self.app.api.get("/api/analysis/jobs", limit=6),
                self.app.api.get("/api/alerts", limit=6),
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
        self.welcome.setVisible(not has_data)
        self.graphs.setVisible(bool(stats.get("completed_sessions") or stats.get("current_stream")))
        points = stats.get("timeline") or []
        self.timeline.set([x["samples"] for x in points], [x["timestamp"] or "" for x in points])
        counts = stats.get("class_counts") or {}
        self.classes.set([counts.get(k, 0) for k in CLASSES], list(CLASSES.values()))
        self.jobs.set(jobs["items"])
        self.alerts.set(alerts["items"])
        self.rate.sample(stats.get("current_stream"))

    def open_job(self, job):
        if job:
            self.app.pages["analysis"].choose_job(job["id"])
            self.app.navigate("analysis")


class ResultsPage(PaginatedPage):
    def init_filters(self, placeholder):
        self.filters = {}
        self.query = QLineEdit()
        self.query.setPlaceholderText(placeholder)
        self.query.setMaxLength(128)
        self.mode = combo(MODES_OPTIONS)
        self.search_timer = self.debounce(self.query, self.apply)

    def apply(self):
        self.search_timer.stop()
        self.offset = 0
        self.filters = dict(q=self.query.text(), mode=self.mode.currentData(), **self.filter_values())
        self.refresh()

    def page_parameters(self):
        return dict(super().page_parameters(), **self.filters)

    def load_page(self, **params):
        return self.app.api.get("/api/" + self.name, **params)

    def add_results(self, card, columns, empty):
        self.box.setSpacing(14)
        card.box.setSpacing(10)
        self.table = ResultsTable(columns, empty, self.viewport())
        card.box.addWidget(self.table)
        self.pager(card.box, self.page)
        for control in (self.paging, self.previous, self.next):
            control.hide()
        self.box.addWidget(card)
        self.displayed_offset = 0

    def received(self, value):
        self.table.set(value["items"])
        if self.displayed_offset != value["offset"]:
            self.table.table.scrollToTop()
            self.displayed_offset = value["offset"]
        self.page_info(value)
        self.paging.setVisible(bool(value["total"]))
        for control in (self.previous, self.next):
            control.setVisible(value["offset"] > 0 or value["total"] > value["limit"])


class History(ResultsPage):
    def __init__(self, app):
        super().__init__(
            app,
            "history",
            "Lịch sử kết quả",
            "Nhập tên file để tìm lại kết quả. Nhấp đúp một dòng để đọc giải thích. Bạn có thể để trống các ô thời gian.",
        )
        self.init_filters("Tìm tên file, nhãn hoặc mã phiên…")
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
        self.from_time = QLineEdit()
        self.from_time.setPlaceholderText("Từ · ISO 8601 có múi giờ")
        self.to_time = QLineEdit()
        self.to_time.setPlaceholderText("Đến · ISO 8601 có múi giờ")
        self.order = combo([("Mới nhất", False), ("Cũ nhất", True)])
        card.box.addLayout(
            row(self.from_time, self.to_time, self.order, button("Áp dụng bộ lọc", self.apply, "filter"))
        )
        self.add_results(
            card,
            [
                ("filename", "Tên file", 120, 8),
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
            from_time=self.from_time.text().strip(),
            to_time=self.to_time.text().strip(),
            ascending=str(self.order.currentData()).lower(),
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
            "Một cảnh báo có thể gộp nhiều dòng AI đánh dấu. Chọn một cảnh báo để xem nguồn và cách kiểm tra. Số cảnh báo không phải số lần bị tấn công.",
        )
        self.current = None
        self.init_filters("Tìm sự kiện…")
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
        card.box.addLayout(
            row(self.query, self.mode, self.severity, self.lifecycle, button("Lọc", self.apply, "filter"))
        )
        self.add_results(
            card,
            [
                ("title", "Sự kiện", 84, 7),
                ("filename", "Dữ liệu", 80, 6),
                ("severity", "Mức độ", 90, 2),
                ("status", "Xử lý", 108, 2),
                ("sample_count", "Số mẫu", 68, 1),
                ("mode", "Nguồn", 103, 2),
                ("evidence_status", "Bằng chứng", 122, 2),
            ],
            "Chưa có cảnh báo phù hợp. Bạn có thể kiểm tra từng dự đoán trong Lịch sử kết quả.",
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
                f"{source} · {value.get('created_at', '—')} · ID {value['id']}\n"
                f"Ưu tiên {cell('severity', value['severity'])} · điểm trung bình {score} · "
                f"dòng/khung {value.get('first_source_row', '—')}–{value.get('last_source_row', '—')} · {cell('evidence_status', value.get('evidence_status'))}\n"
                "Chưa xác minh tấn công. Điểm AI không đo nguy cơ bị tấn công. Đánh dấu đã xử lý chỉ cập nhật trạng thái.\n"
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
            "AI đọc những gì?",
            "AI xem các thông tin như độ dài, loại gói, tần số và tín hiệu. Mỗi loại gói có thể thiếu một số trường.",
        )
        categories = text(" · ".join(CLASS_FULL.values()), "muted", True)
        categories.setToolTip(CLASS_HELP)
        context.box.addWidget(categories)
        self.status = text("Đang đọc thông tin AI…", "muted", True)
        context.box.addWidget(self.status)
        self.box.addWidget(context)
        benchmark = Card(
            "AI làm đúng bao nhiêu trên dữ liệu thử nghiệm?",
            "Precision cho biết trong các dòng AI chọn vào một nhóm, bao nhiêu phần trăm là đúng. Recall cho biết AI tìm được bao nhiêu phần trăm số dòng thực sự thuộc nhóm đó. F1 cân bằng hai chỉ số này.",
        )
        self.benchmark_status = text("Máy chưa có báo cáo kiểm thử phù hợp để đối chiếu.", "muted", True)
        benchmark.box.addWidget(self.benchmark_status)
        self.benchmark = DataTable(
            [("label", "Nhóm"), ("precision", "Precision"), ("recall", "Recall"), ("f1", "F1")],
            empty="Chưa có báo cáo dataset phù hợp với model hiện tại.",
            height=270,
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
        visuals_box.addWidget(
            text("Ảnh kết quả huấn luyện đã lưu · không phải độ chính xác mạng hiện tại", "muted", True)
        )
        figures = QTabWidget()
        visuals_box.addWidget(figures)
        for name, title in (
            ("confusion_matrix.png", "Ma trận phân loại"),
            ("feature_importance.png", "Thông tin đầu vào quan trọng"),
        ):
            label = FittedImage(ROOT / "saved_models" / name)
            figures.addTab(label, title)
        self.tabs.addTab(visuals, "Biểu đồ đã lưu")
        self.detail = Details(260)
        self.tabs.addTab(self.detail, "Metadata & hash")
        self.finish()

    def refresh(self):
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
            f"Trong kết quả đã lưu, AI phân loại đúng {accuracy:.2%} số dòng. Điểm F1 trung bình của bốn nhóm là {f1:.2%}.\nChưa kiểm chứng hiệu quả trên mạng độc lập."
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
                self.benchmark_status.setText(
                    f"Bản sao AWID Test · {number(metrics['evaluated_rows'])} dòng · Tỷ lệ đoán đúng {metrics['accuracy']:.2%} · Macro-F1 {metrics['macro_f1']:.2%}\nChưa xác minh độc lập nguồn dữ liệu và mức trùng với tập huấn luyện. Xem cột Recall để biết nhóm nào dễ bị bỏ sót."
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
            "Xuất kết quả đã hoàn tất thành CSV hoặc PDF. Nguồn dữ liệu và phạm vi giữ lại luôn được ghi rõ.",
        )
        self.pending_job = None
        self.job_choices = []
        form = Card("Tạo báo cáo")
        self.job = combo([])
        self.scope = combo(
            [
                ("Tóm tắt kết quả", "summary"),
                ("Chi tiết kỹ thuật", "retained_detections"),
                ("Cảnh báo chi tiết", "threat_events"),
            ]
        )
        self.format = combo([("CSV", "csv"), ("PDF tóm tắt", "pdf")])
        form.box.addLayout(row(self.job, self.scope, self.format))
        self.format.currentIndexChanged.connect(self.format_changed)
        form.box.addWidget(
            text(
                "Tóm tắt: số mẫu, phân loại và nhận định bằng tiếng Việt. Chi tiết kỹ thuật: dữ liệu từng dòng để đối chiếu.",
                "muted",
                True,
            )
        )
        self.capability = text("Đang kiểm tra khả năng xuất…", "muted")
        form.box.addWidget(self.capability)
        self.create_button = button("Tạo báo cáo", self.create, "reports", "primary")
        form.box.addWidget(self.create_button)
        self.box.addWidget(form)
        listing = Card("Báo cáo đã tạo")
        self.table = DataTable(
            [
                ("id", "Mã báo cáo"),
                ("format", "Định dạng"),
                ("scope", "Nội dung"),
                ("status", "Trạng thái"),
                ("created_at", "Thời gian"),
            ],
            empty="Chưa có báo cáo. Chọn một phiên hoàn tất để tạo báo cáo.",
            height=320,
        )
        listing.box.addWidget(self.table)
        self.pager(listing.box, self.page)
        listing.box.addLayout(
            row(
                button("Lưu file về máy", self.download, "download"),
                button("Xóa báo cáo", self.delete, "trash", "danger"),
            )
        )
        self.box.addWidget(listing)
        self.limits = technical(self.box, "Giới hạn xuất báo cáo")
        self.finish()

    def select_job(self, key):
        self.pending_job = key
        self.refresh()

    def format_changed(self):
        if self.format.currentData() == "pdf":
            select_value(self.scope, "threat_events")
        self.scope.setEnabled(self.format.currentData() != "pdf")

    def load_page(self, **params):
        api = self.app.api
        return (
            api.get("/api/reports", **params),
            api.get("/api/analysis/jobs", status="complete", limit=200),
            api.get("/api/reports/capabilities"),
        )

    def received(self, value):
        reports, jobs, capabilities = value
        self.table.set(reports["items"])
        self.page_info(reports)
        choices = [
            (item["id"], item["filename"], (item.get("summary") or {}).get("samples", 0))
            for item in jobs["items"]
        ]
        if choices != self.job_choices or self.pending_job:
            selected = self.pending_job or self.job.currentData()
            if choices != self.job_choices:
                self.job.clear()
                for key, filename, samples in choices:
                    self.job.addItem(f"{filename} · {number(samples)} mẫu", key)
                self.job_choices = choices
            self.job.setCurrentIndex(max(0, self.job.findData(selected)) if choices else -1)
            self.pending_job = None
        self.create_button.setEnabled(bool(choices))
        self.capability.setText(
            "CSV sẵn sàng · PDF " + ("sẵn sàng" if capabilities.get("pdf") else "chưa có thư viện/font phù hợp")
        )
        self.limits.set(capabilities)
        self.format.model().item(1).setEnabled(bool(capabilities.get("pdf")))

    def create(self):
        if not self.job.currentData():
            self.app.error(ValueError("Chọn phiên đã phân tích hoàn tất."))
            return
        body = {
            "job_id": self.job.currentData(),
            "scope": self.scope.currentData(),
            "format": self.format.currentData(),
        }
        if body["scope"] == "summary":
            body.update(scope="retained_detections", layout="summary")
        self.request(
            "create", lambda: self.app.api.request("POST", "/api/reports", body), lambda _: self.refresh()
        )

    def download(self):
        item = self.table.current()
        if not item:
            self.app.error(ValueError("Chọn báo cáo để lưu."))
            return
        path = save_file(self, "wifi-report-" + item["id"][:8] + "." + item["format"])
        if path:
            self.request(
                "download",
                lambda: self.app.api.download(item["id"], path),
                lambda _: self.app.notify("Đã lưu báo cáo: " + path),
            )

    def delete(self):
        item = self.table.current()
        if item and confirm(self, "Xóa báo cáo", "Xóa bản báo cáo đang lưu trong ứng dụng?", True):
            self.request(
                "delete",
                lambda: self.app.api.request("DELETE", "/api/reports/" + item["id"]),
                lambda _: self.refresh(),
            )


class Settings(Page):
    def __init__(self, app):
        super().__init__(
            app,
            "settings",
            "Cài đặt",
            "Bạn có thể đổi cỡ chữ và màu giao diện. Nếu mới sử dụng, hãy giữ các cài đặt xử lý mặc định.",
        )
        appearance = Card("Giao diện", "Bấm Áp dụng giao diện để thấy thay đổi ngay.")
        self.theme = combo([("Tối · Midnight SOC", "dark"), ("Sáng · Slate", "light")])
        select_value(self.theme, app.theme_name)
        self.font = QSpinBox()
        self.font.setRange(12, 16)
        self.font.setValue(app.font_size)
        field(appearance.box, "Chế độ hiển thị", self.theme)
        field(appearance.box, "Cỡ chữ giao diện", self.font)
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
            f"{limits['analysis_workers']} worker · {limits['inference_cpu_threads']} luồng inference · dữ liệu xử lý trên máy"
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
    ("live", "Giám sát Wi-Fi", Monitoring),
    ("alerts", "Cảnh báo", Alerts),
    ("history", "Lịch sử kết quả", History),
    ("model", "Mô hình AI", Model),
    ("reports", "Báo cáo", Reports),
    ("settings", "Cài đặt", Settings),
]
