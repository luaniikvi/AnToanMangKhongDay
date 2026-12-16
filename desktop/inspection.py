"""File analysis, evaluation and per-sample inspection for the native workspace."""

import re
import sys
import time
import uuid
from collections import deque
from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import QSignalBlocker, QTimer, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QLineEdit,
    QCheckBox,
    QComboBox,
    QDialog,
    QHeaderView,
    QPlainTextEdit,
    QProgressBar,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from backend.app.config import DEMO_CSV, MIB
from file_manager import LABEL_MAPPING

from .api import UploadProgress
from .design import (
    Bar,
    Card,
    Chart,
    ContentTab,
    DataTable,
    Details,
    DropZone,
    Metrics,
    ResultsTable,
    button,
    combo,
    text,
    wrap_long_words,
)
from .presentation import (
    CLASS_FULL,
    CLASSES,
    cell,
    comparison_label,
    coverage,
    number,
    present_analysis,
    preview_text,
    sample_summary,
)
from .qt_base import (
    PaginatedPage, TableEditor, choose_file, dialog_footer, disclosure, page_buttons, row, size_dialog, update_pager,
)

LABELS = tuple(CLASSES)
PREVIEW = "/api/analysis/preview/"
BAD_EXTENSION = "Định dạng không được hỗ trợ. Vui lòng chọn file CSV, PCAP hoặc PCAPNG."
FILE_CHANGED = "File đã thay đổi sau khi kiểm tra. Hãy chọn lại file để kiểm tra phiên bản mới."


def file_stamp(path):
    info = path.stat()
    return info.st_size, info.st_mtime_ns, info.st_ino


SESSION_COLUMNS = [
    ("filename", "Tên file", 206, 11),
    ("ssid", "Tên Wi-Fi", 132, 6),
    ("session_date", "Ngày", 105, 1),
    ("session_time", "Giờ", 85, 1),
    ("mode", "Nguồn", 106, 1),
    ("status", "Trạng thái", 147, 2),
    ("samples", "Số mẫu", 86, 1),
]


def display_session(item):
    summary = item.get("summary") or {}
    raw = (item.get("session_at") or summary.get("capture_started_at")
           or item.get("started_at") or item.get("created_at"))
    stamp = datetime.fromisoformat(raw).astimezone() if raw else None
    return dict(item, filename=item.get("name") or item.get("filename"), ssid=item.get("ssid") or "Không xác định",
                session_at=stamp.isoformat() if stamp else None,
                session_date=stamp.strftime("%d/%m/%Y") if stamp else "—",
                session_time=stamp.strftime("%H:%M:%S") if stamp else "—",
                samples=item.get("samples", summary.get("samples")))


def evaluation_html(job, colors):
    if job["status"] != "complete":
        return "Chỉ đánh giá phiên hoàn tất."
    m = job["summary"].get("metrics")
    if not m:
        return "Không có nhãn thật. Không tính Accuracy, Precision, Recall hay F1."
    n = m["evaluated_rows"]
    if not n:
        return f"Có {number(m['labeled_rows'])} mẫu có nhãn nhưng không có dự đoán đủ dữ liệu để đối chiếu."
    a = m["confusion_matrix_true_rows_predicted_columns"]
    correct = sum(line[i] for i, line in enumerate(a))
    weighted = m.get("weighted_f1")
    if weighted is None:  # Sessions saved before the aggregate was persisted.
        weighted = sum(c["support"] * c["f1"] for c in m["per_class"]) / n
    total = job["summary"].get("samples", m["labeled_rows"])
    lines = [
        f"Đánh giá {n}/{total} mẫu, gồm dự đoán điểm thấp. Có {m['labeled_rows']} mẫu có nhãn. Loại khỏi đánh giá {total - n} mẫu.",
        f"Accuracy {m['accuracy']:.2%}     Macro-F1 {m['macro_f1']:.2%}     Weighted-F1 {weighted:.2%}",
        f"Đúng {correct}    Sai {n - correct}    FP (Normal → tấn công) {sum(a[0][1:])}    FN (tấn công → Normal) {sum(r[0] for r in a[1:])}",
        "FP và FN gộp so sánh Normal với ba nhóm bất thường. Bảng từng lớp so sánh mỗi lớp với các lớp còn lại.",
        f"Bộ lọc áp dụng cho {job['retained_rows']} dòng lưu. Nhãn từ file, chưa xác minh độc lập.",
    ]

    def table(headers, records, matrix=False):
        output = ['<table width="100%" cellspacing="2" cellpadding="5"><tr>']
        output.extend(f'<th bgcolor="{colors["selected"]}">{escape(name)}</th>' for name in headers)
        output.append("</tr>")
        for i, values in enumerate(records):
            output.append("<tr>")
            for j, value in enumerate(values):
                color = colors["text"]
                if matrix and j and value:
                    color = colors["good" if i == j - 1 else "warn"]
                output.append(f'<td align="center" style="color:{color}">{escape(str(value))}</td>')
            output.append("</tr>")
        return "".join(output) + "</table>"

    classes = [k.title() for k in m["class_order"]]
    confusion = table(["Thật / AI", *classes], [[name, *line] for name, line in zip(classes, a)], True)
    rows = []
    for i, values in enumerate(m["per_class"]):
        support = values["support"]
        predicted = values.get("predicted", sum(row[i] for row in a))
        rows.append([
            values["label"].title(), number(support), number(predicted),
            f"{values['precision']:.2%}" if predicted else "—",
            f"{values['recall']:.2%}" if support else "—",
            f"{values['f1']:.2%}" if support or predicted else "—",
            number(values.get("false_positive", predicted - a[i][i])),
            number(values.get("false_negative", support - a[i][i])),
        ])
    scores = table(["Lớp", "Nhãn gốc", "Dự đoán", "Precision", "Recall", "F1", "FP", "FN"], rows)
    return (
        "<br>".join(escape(line) for line in lines)
        + "<p><b>Ma trận nhầm lẫn</b></p>"
        + confusion
        + "<p><b>Chỉ số từng lớp</b></p>"
        + scores
        + "<p>Dấu — chỉ tỷ lệ chưa xác định vì mẫu số bằng 0. Khi tính trung bình, bộ đánh giá dùng 0 cho các tỷ lệ này.</p>"
    )


def label(index):
    return LABELS[index].title() if index is not None else "—"


def inspect(page, record):
    if not record:
        page.app.error(ValueError("Chọn một dòng để xem bằng chứng."))
        return
    key = record["id"]

    def show(data):
        dialog = SampleDialog(page, data)
        dialog.exec()
        dialog.deleteLater()

    page.request("inspect", lambda: page.app.api.get(f"/api/detections/{key}/explanation"), show)


class SampleDialog(QDialog):
    def __init__(self, parent, data):
        super().__init__(parent)
        self.colors = parent.app.colors
        r = data["detection"]
        self.setWindowTitle(f"Dòng / khung {r['source_row']} · {cell('mode', r['mode'])} · {r['job_id'][:8]}")
        size_dialog(self, 940, 650)
        layout = QVBoxLayout(self)
        self.verdict = text(sample_summary(r), "section", True)
        layout.addWidget(self.verdict)
        layout.addWidget(
            text(
                f"AI dự đoán   {label(r['class_id'])}     ·     Nhãn gốc   {label(r['expected_class_id'])}"
                f"     ·     {cell('status', r['status'])}     ·     {number(r.get('available_features'))}/75 đặc trưng",
                "muted",
                True,
            )
        )
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)
        self.xai = data["explanation"]
        overview = QWidget()
        intro = QVBoxLayout(overview)
        intro.setContentsMargins(20, 20, 20, 20)
        intro.setSpacing(16)
        self.tabs.addTab(overview, "Đọc nhanh")
        if self.xai:
            key = r["predicted_label"]
            values = self.xai["classes"][key]["contributions"]
            intro.addWidget(text("Yếu tố ảnh hưởng chính", "section", True))
            for i in sorted(range(len(values)), key=lambda i: -abs(values[i]))[:3]:
                if not values[i]:
                    continue
                feature = self.xai["features"][i]
                observed = "thiếu dữ liệu" if feature["value"] is None else f"giá trị {feature['value']:g}"
                effect = "tăng" if values[i] > 0 else "giảm"
                intro.addWidget(
                    text(
                        f"•  {feature['meaning']} ({observed}) làm {effect} điểm nhóm {CLASS_FULL[key]}.",
                        None,
                        True,
                    )
                )
            intro.addWidget(
                text(
                    "Các yếu tố này giải thích cách AI tính điểm. Chúng chưa đủ để xác định nguyên nhân hay xác nhận tấn công.",
                    "muted",
                    True,
                )
            )
        else:
            intro.addWidget(text(data["notice"], "muted", True))
        if r["class_id"] is None:
            intro.addWidget(text("Thiếu dữ liệu để phân loại. Kiểm tra lại file nguồn.", None, True))
        intro.addStretch()
        scores = "     ".join(f"{k.title()}  {v:.6f}" for k, v in (r["class_probabilities"] or {}).items())
        if self.xai:
            panel = QWidget()
            box = QVBoxLayout(panel)
            box.addWidget(
                text(f"{r['available_features']}/75 đặc trưng có dữ liệu     ·     {scores}", "muted", True)
            )
            self.category = combo([(k.title(), k) for k in LABELS])
            self.category.setCurrentIndex(self.category.findData(r["predicted_label"]))
            self.top = combo([(f"Top {n}", n) for n in (5, 10, 20)])
            self.total = text("", "muted", True)
            box.addLayout(row(self.category, self.top, self.total))
            self.chart = DataTable(
                [
                    ("name", "Mã"),
                    ("field", "Trường AWID"),
                    ("meaning", "Ý nghĩa"),
                    ("value", "Đầu vào"),
                    ("delta", "Đóng góp"),
                    ("bar", "−  Điểm thô  +"),
                ],
                height=295,
            )
            head = self.chart.table.horizontalHeader()
            self.chart.table.setItemDelegateForColumn(5, Bar(self.chart.table))
            head.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            for i, width in enumerate((75, 155, 238, 90, 100, 190)):
                self.chart.table.setColumnWidth(i, width)
            box.addWidget(self.chart)
            self.chart.table.horizontalHeader().setToolTip(
                "Xếp theo độ lớn tuyệt đối. Trái giảm điểm thô, phải tăng điểm thô. "
                "Giá trị thiếu vẫn có thể ảnh hưởng qua nhánh mặc định của cây."
            )
            self.tabs.addTab(panel, "Giải thích AI")
            self.category.currentIndexChanged.connect(self.render_class)
            self.top.currentIndexChanged.connect(self.render_class)
            self.render_class()
            missing = [f for f in self.xai["features"] if f["value"] is None]
            self.list_fields(missing, f"Thiếu ({len(missing)})")
            self.list_fields(self.xai["features"], "75 đầu vào")
        elif scores:
            intro.addWidget(text("Điểm phân loại của AI     " + scores, "muted", True))
        frame = QPlainTextEdit()
        frame.setReadOnly(True)
        from backend.app.core.frame_view import FIELDS

        observed = data["frame"]
        if observed:
            links = {}
            for feature in (self.xai or {}).get("features", []):
                links.setdefault(feature["tshark"], []).append(feature["name"])
            lines = [f"{observed.get('type', 'Chưa rõ loại')} · — = không có dữ liệu"]
            lines.extend(
                f"{key}    {observed.get(key, '—')}    {'  '.join(links.get(key, []))}"
                for key in ("frame.number", *FIELDS, "wlan.ssid.hex")
            )
            frame.setPlainText("\n".join(lines))
        else:
            frame.setPlainText(
                "Không còn thông tin gói tin để hiển thị. Hãy mở lại file nguồn và phân tích lại nếu có dữ liệu khung."
            )
        self.tabs.addTab(frame, "Khung 802.11")
        layout.addWidget(dialog_footer(self))

    def list_fields(self, items, title):
        table = DataTable(
            [
                ("name", "Mã"),
                ("field", "AWID"),
                ("tshark", "TShark"),
                ("meaning", "Ý nghĩa"),
                ("value", "Giá trị"),
            ],
            empty="Không có trường thiếu.",
            height=340,
        )
        table.set(items)
        self.tabs.addTab(table, title)

    def render_class(self):
        selected = self.xai["classes"][self.category.currentData()]
        delta = selected["contributions"]
        order = sorted(range(len(delta)), key=lambda i: -abs(delta[i]))[: self.top.currentData()]
        peak = max(map(abs, delta)) or 1
        rows = [dict(self.xai["features"][i], delta=f"{delta[i]:+.6f}", bar=delta[i] / peak) for i in order]
        self.chart.set(rows)
        self.total.setText(
            f"Nền {selected['base']:.6f}   +   tổng 75 ({sum(delta):+.6f})   =   điểm thô {selected['raw']:.6f}"
        )


class FeatureDialog(QDialog):
    def __init__(self, parent, item):
        super().__init__(parent)
        self.setWindowTitle("Chi tiết đặc trưng")
        layout = QVBoxLayout(self)
        caption = text(wrap_long_words(item["filename"]), "section", True)
        caption.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(caption)
        layout.addWidget(text(
            f"Tỷ lệ có dữ liệu được tính trên {number(item.get('checked_samples'))} mẫu Wi-Fi đã kiểm tra. "
            "Một trường có thể có trong cấu trúc nhưng không có giá trị ở từng khung.",
            "muted", True))
        self.grid = DataTable([
            ("name", "Đặc trưng"), ("awid_field", "AWID"), ("tshark_field", "Wireshark / TShark"),
            ("meaning", "Ý nghĩa"), ("source", "Cột nguồn"), ("presence", "Có dữ liệu"),
            ("state", "Trạng thái"),
        ], height=230)
        self.grid.search.setPlaceholderText("Tìm đặc trưng, trường kỹ thuật hoặc cột nguồn…")
        self.grid.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for i, width in enumerate((110, 190, 205, 245, 160, 120, 190)):
            self.grid.table.setColumnWidth(i, width)
        self.grid.set([
            dict(feature, presence=coverage(feature.get("coverage")), state=feature.get("status"),
                 meaning=feature.get("meaning") or "Chưa xác định")
            for feature in item["features"]
        ])
        layout.addWidget(self.grid)
        for key, title in (("ignored_columns", "Cột bỏ qua"), ("missing_features", "Đặc trưng thiếu")):
            names = item.get(key)
            if names:
                body = QPlainTextEdit(", ".join(names))
                body.setReadOnly(True)
                body.setMaximumHeight(86)
                layout.addWidget(disclosure(f"{title} ({len(names)})", body))
                layout.addWidget(body)
        layout.addWidget(dialog_footer(self))
        size_dialog(self, 1280, 660)


class Analysis(PaginatedPage):
    def __init__(self, app):
        super().__init__(
            app,
            "analysis",
            "Phân tích file",
            "Chọn file, xem kết quả kiểm tra tương thích rồi bấm Bắt đầu phân tích.",
        )
        self.job_id = None
        self.job = None
        self.keep_history = False
        self.job_offset = self.job_total = 0
        self.job_query = ""
        self.path = None
        self.uploading = False
        self.selected_paths = []
        self.previews = []
        self.transfer = None
        self.preview_ids = set()
        self.preview_timer = QTimer(self)
        self.preview_timer.timeout.connect(self.update_preview_progress)
        self.batch = deque()
        self.active_upload = None
        self.cancel_after_upload = False
        self.batch_timer = QTimer(self)
        self.batch_timer.setInterval(900)
        self.batch_timer.timeout.connect(self.poll_batch)
        self.add_split(self.source_card(), self.create_preview_card(), self.create_result_card()).setSizes([440, 560, 560])
        self.add_result_tabs()
        self.set_result_controls(False)
        self.tabs.hide()
        self.finish()

    def source_card(self):
        source = Card("1. Chọn dữ liệu")
        self.drop = DropZone()
        self.drop.dropped.connect(self.set_files)
        self.drop.clicked.connect(self.choose)
        source.box.addWidget(self.drop, 1)
        self.pick = button("Chọn file từ máy", self.choose, "folder")
        self.example = button("Dùng file mẫu", self.try_example, "analysis")
        self.example.setVisible(DEMO_CSV.is_file())
        source.box.addLayout(row(self.pick, self.example))
        self.path_label = text("", "muted", True)
        self.path_label.hide()
        self.example.setToolTip("File AWID có nhãn gốc. Phiên mẫu được lưu trong lịch sử.")
        source.box.addWidget(self.path_label)
        self.analysis_mode = combo([("Tự nhận diện", "auto"), ("Chỉ TCP/IP", "network"), ("Chỉ Wi-Fi (AWID 2)", "wireless")])
        self.analysis_mode.setToolTip("Tự kết hợp Wi-Fi và TCP/IP khi bản ghi hỗ trợ cả hai.")
        source.box.addWidget(self.analysis_mode)
        self.analysis_mode.hide()
        self.use_key = QCheckBox("Dùng khóa phiên Wi-Fi đã được cấp phép")
        self.use_key.hide()
        source.box.addWidget(self.use_key)
        self.analysis_mode.currentIndexChanged.connect(self.check_files)
        self.path_label.setTextFormat(Qt.TextFormat.PlainText)
        self.start_button = button("Bắt đầu phân tích", self.analyze, "play", "primary")
        self.cancel_button = button("Hủy tác vụ", self.cancel, "stop")
        self.start_button.setEnabled(False)
        self.cancel_button.setEnabled(False)
        source.box.addLayout(row(self.start_button, self.cancel_button))
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 100)
        self.progress.hide()
        source.box.addWidget(self.progress)
        return source

    def create_preview_card(self):
        card = self.preview_card = Card("2. Kiểm tra tương thích")
        card.hide()
        self.preview_file = combo([])
        self.preview_file.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.preview_file.currentIndexChanged.connect(self.display_preview)
        self.preview_status = text("", "section", True)
        self.preview_summary = text("", None, True)
        for label in (self.preview_status, self.preview_summary):
            label.setTextFormat(Qt.TextFormat.PlainText)
        self.preview_notes = QPlainTextEdit()
        self.preview_notes.setReadOnly(True)
        self.preview_notes.setMaximumHeight(110)
        self.feature_button = button("Xem chi tiết đặc trưng", self.feature_details, "list")
        for widget in (self.preview_file, self.preview_status, self.preview_summary, self.preview_notes):
            card.box.addWidget(widget)
        card.box.addStretch()
        card.box.addWidget(self.feature_button)
        return card

    def create_result_card(self):
        result = Card("3. Đọc kết quả")
        self.result_card = result
        result.hide()
        self.phase = text("", "eyebrow")
        self.heading = text("", "section", True)
        self.message = text("", None, True)
        result.box.addWidget(self.phase)
        result.box.addWidget(self.heading)
        result.box.addWidget(self.message)
        self.result_counts = text("", None, True)
        result.box.addWidget(self.result_counts)
        self.label_check = text("", None, True)
        self.label_check.setObjectName("inset")
        self.label_check.setMargin(9)
        result.box.addWidget(self.label_check)
        self.notices = text("", "muted", True)
        result.box.addWidget(self.notices)
        self.review_button = button("Xem từng dòng", self.review, "analysis", "primary")
        result.box.addWidget(self.review_button)
        self.report_button = button("Tạo báo cáo", self.report, "reports")
        self.report_button.setEnabled(False)
        result.box.addWidget(self.report_button)
        self.wireless_button = button("Xem gói tin và điểm phát Wi-Fi", self.show_wireless, "live")
        result.box.addWidget(self.wireless_button)
        self.network_button = button("Gói mạng, DNS và bảo mật Wi-Fi", lambda: self.app.pages["network"].open_session(self.job_id), "network")
        result.box.addWidget(self.network_button)
        self.network_button.hide()
        self.message.setTextFormat(Qt.TextFormat.PlainText)
        self.phase.setTextFormat(Qt.TextFormat.PlainText)
        return result

    def add_result_tabs(self):
        self.metrics = Metrics(
            ["Đã đọc", "Bình thường", "AI đánh dấu", "Thiếu dữ liệu"],
            notes=[
                "Dòng dữ liệu hoặc gói tin",
                "Theo dự đoán của AI",
                "Số mẫu cần kiểm tra",
                "AI chưa thể phân loại",
            ],
        )
        self.box.addWidget(self.metrics)
        self.tabs = QTabWidget()
        self.box.addWidget(self.tabs)
        details = ContentTab()
        detail_box = details.box
        detail_box.setContentsMargins(0, 16, 0, 0)
        self.comparison = combo(
            [
                ("Tất cả mẫu", None),
                ("AI đoán đúng", "correct"),
                ("AI đoán sai", "wrong"),
                ("Báo nhầm · FP", "fp"),
                ("Bỏ sót · FN", "fn"),
                ("Flooding → Normal", "flood_miss"),
            ]
        )
        choices = [(key.title(), LABEL_MAPPING[key]) for key in CLASSES]
        self.truth = combo([("Nhãn gốc", None)] + [("Gốc · " + name, value) for name, value in choices])
        self.predicted = combo([("Nhãn AI", None)] + choices)
        self.predicted.setToolTip("Lọc theo dự đoán AI, độc lập với nhãn gốc trong file.")
        for control in (self.comparison, self.truth, self.predicted):
            control.activated.connect(self.filter_rows)
        self.criteria = {}
        self.rendered_criteria = None
        self.rendered_colors = None
        self.record_items = []
        detail_box.addLayout(
            row(self.comparison, self.truth, self.predicted, button("Lọc mẫu", self.filter_rows, "filter"))
        )
        self.records = ResultsTable(
            [
                ("source_row", "Dòng / gói", 100, 1),
                ("truth", "Nhãn gốc", 115, 2),
                ("predicted_label", "AI dự đoán", 135, 3),
                ("verdict", "Đối chiếu", 124, 2),
                ("prediction_score", "Điểm AI", 88, 1),
                ("status", "Chất lượng", 162, 3),
                ("mode", "Nguồn", 120, 2),
                ("available_features", "Có / 75", 84, 1),
            ],
            empty="Không có dòng phù hợp trong phần đã lưu.",
            page_viewport=self.viewport(),
            visible_rows=20,
        )
        detail_box.addWidget(self.records)
        self.records.table.doubleClicked.connect(lambda: inspect(self, self.records.current()))
        detail_box.addWidget(text(
            "Cột Có / 75 đếm đặc trưng thực có trên từng mẫu. Điểm AI chưa hiệu chỉnh, "
            "không cho biết xác suất mạng bị tấn công. Độ chính xác cần nhãn gốc để đối chiếu.",
            "muted", True))
        detail_box.addWidget(
            button("Vì sao AI chọn kết quả này?", lambda: inspect(self, self.records.current()), "model")
        )
        self.pager(detail_box, self.page)
        self.tabs.addTab(details, "Chi tiết kết quả")
        self.evaluation = QTextBrowser()
        self.evaluation.setOpenLinks(False)
        self.evaluation.setMinimumHeight(330)
        self.evaluation.setToolTip(
            "Ma trận có hàng là nhãn gốc, cột là dự đoán. "
            "Macro-F1 là trung bình F1 của bốn lớp."
        )
        self.evaluation_content = None
        self.evaluation.setReadOnly(True)
        self.evaluation.setPlaceholderText("Chọn phiên CSV có nhãn để xem sai số.")
        evaluation_tab = ContentTab()
        evaluation_tab.box.addWidget(self.evaluation)
        self.tabs.addTab(evaluation_tab, "Sai số AI")
        history = ContentTab()
        self.jobs = ResultsTable(
            SESSION_COLUMNS,
            "Không có phiên phù hợp.",
            self.viewport(),
            color_by="status",
            visible_rows=20,
            local_search=False,
        )
        self.jobs.search.setMaxLength(128)
        self.jobs.search.setPlaceholderText("Tìm tên file, tên Wi-Fi hoặc ngày giờ…")
        self.jobs.search.setToolTip("Tìm trong tất cả các phiên theo tên hoặc dd/MM/yyyy HH:mm:ss.")
        self.job_timer = self.debounce(self.jobs.search, self.search_jobs)
        self.jobs.search.returnPressed.connect(self.search_jobs)
        history.box.addWidget(self.jobs)
        self.jobs.selected.connect(self.select_session)
        self.jobs.table.doubleClicked.connect(self.open_session)
        self.jobs.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.rename = button("Đổi tên", self.rename_session, "edit")
        self.editor = TableEditor(self.jobs, self.delete, normal_controls=(self.rename,))
        actions = row(self.rename, self.editor)
        actions.addStretch()
        self.job_previous, self.job_next = page_buttons(actions, self.job_page)
        history.box.addLayout(actions)
        history.box.addStretch()
        self.tabs.addTab(history, "Các lần phân tích")
        self.info = Details(250)
        info_tab = ContentTab()
        info_tab.box.addWidget(self.info)
        self.tabs.addTab(info_tab, "Thông tin kỹ thuật")
        chart_tab = ContentTab()
        chart_tab.box.addWidget(text(
            "Phân bố 4 lớp trên toàn bộ mẫu đã phân loại. Mẫu thiếu dữ liệu không thuộc nhóm Normal.",
            "muted", True))
        self.prediction_chart = Chart("donut", "Không có mẫu đủ dữ liệu để phân loại.")
        chart_tab.box.addWidget(self.prediction_chart)
        self.chart_index = self.tabs.addTab(chart_tab, "Phân bố AI")

    def set_result_controls(self, complete, labeled=False):
        if not complete:
            self.network_button.hide()
            self.label_check.clear()
            self.label_check.hide()
        for control in (self.review_button, self.report_button, self.wireless_button, self.metrics):
            control.setVisible(complete)
        self.comparison.setVisible(labeled)
        self.truth.setVisible(labeled)
        self.records.table.setColumnHidden(1, not labeled)
        self.records.table.setColumnHidden(3, not labeled)
        self.records.table.setColumnHidden(6, labeled)
        self.records.fit_columns(self.records.table.viewport().width())
        self.tabs.setTabVisible(0, complete)
        self.tabs.setTabVisible(1, labeled)
        self.tabs.setTabVisible(3, bool(self.job))
        self.tabs.setTabVisible(self.chart_index, complete)
        self.result_counts.setVisible(complete)
        hint = "File không có nhãn gốc nên chưa biết AI đoán đúng hay sai."
        if labeled:
            hint = (
                "File đánh dấu các dòng này là tấn công nhưng AI xếp vào nhóm bình thường."
                if self.criteria.get("comparison") in ("fn", "flood_miss")
                else "Nhãn gốc là đáp án trong file. So với cột AI dự đoán để tìm dòng sai."
            )
        self.tabs.setTabToolTip(0, hint + " Nhấp đúp một dòng để xem giải thích.")

    def try_example(self):
        if not DEMO_CSV.is_file():
            self.app.error(ValueError("Không tìm thấy file mẫu trên máy. Hãy chọn file của bạn."))
            return
        self.set_file(DEMO_CSV)

    def review(self):
        if not self.job or self.job_id != self.job["id"]:
            return
        view = present_analysis(self.job)
        self.records.search.clear()
        self.comparison.setCurrentIndex(self.comparison.findData(view.comparison) if view.comparison else 0)
        self.truth.setCurrentIndex(0)
        self.predicted.setCurrentIndex(
            self.predicted.findData(view.predicted_class) if view.predicted_class is not None else 0
        )
        self.tabs.setCurrentIndex(0)
        self.filter_rows()
        self.verticalScrollBar().setValue(self.verticalScrollBar().maximum())

    def choose(self):
        paths = choose_file(self, multiple=True)
        if paths:
            self.set_files(paths)

    def show_key_option(self):
        allowed = (sys.platform == "linux" and len(self.selected_paths) == 1
                   and self.selected_paths[0].suffix.lower() in (".pcap", ".pcapng")
                   and self.analysis_mode.currentData() == "auto" and len(self.previews) == 1
                   and self.previews[0].get("can_start") and bool(self.previews[0].get("mapped_count")))
        self.use_key.setVisible(allowed)
        if not allowed:
            self.use_key.setChecked(False)

    def key_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Khóa phiên Wi-Fi")
        box = QVBoxLayout(dialog)
        box.addWidget(text("Chỉ dùng TK đã cấp cho bản ghi này. Không nhập mật khẩu Wi-Fi.", "muted", True))
        ap, device, tk = QLineEdit(), QLineEdit(), QLineEdit()
        tk.setEchoMode(QLineEdit.EchoMode.Password)
        tk.setMaxLength(64)
        for control, caption in ((ap, "BSSID"), (device, "MAC thiết bị"), (tk, "TK (32 hoặc 64 ký tự hex)")):
            box.addWidget(text(caption, "muted"))
            box.addWidget(control)
        authorized = QCheckBox("Tôi được phép sử dụng khóa cho phiên này")
        box.addWidget(authorized)
        box.addWidget(dialog_footer(dialog, "Xác nhận", cancel=True))
        size_dialog(dialog, 560, 440)
        try:
            if not dialog.exec():
                return None
            mac = r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}"
            if not (authorized.isChecked() and re.fullmatch(mac, ap.text().strip())
                    and re.fullmatch(mac, device.text().strip()) and re.fullmatch(r"(?:[0-9a-fA-F]{32}){1,2}", tk.text())):
                self.app.error(ValueError("Kiểm tra địa chỉ MAC, khóa TK và quyền sử dụng."))
                return None
            return dict(key_type="tk", key=tk.text(), authorized=True, bssid=ap.text().strip(), device=device.text().strip())
        finally:
            tk.clear()
            dialog.deleteLater()

    def set_file(self, path):
        self.set_files([path])

    def set_files(self, paths):
        if self.uploading or self.batch_timer.isActive() or (self.job and self.job["status"] in ("running", "queued")):
            self.app.notify("Chờ quá trình phân tích kết thúc hoặc hủy tác vụ trước khi chọn thêm file.")
            return
        if not paths:
            return
        self.discard_previews()
        self.selected_paths = []
        self.path = None
        self.path_label.hide()
        self.analysis_mode.hide()
        self.use_key.hide()
        self.use_key.setChecked(False)
        paths = [Path(p) for p in paths]
        if any(p.suffix.lower() not in (".csv", ".pcap", ".pcapng") for p in paths):
            self.app.error(ValueError(BAD_EXTENSION))
            return
        if len(paths) > 16:
            self.app.error(ValueError("Chọn tối đa 16 file mỗi lần để kiểm tra tương thích."))
            return
        if not all(p.is_file() for p in paths):
            self.app.error(ValueError("Không tìm thấy file. Hãy chọn lại một file trên máy."))
            return
        self.selected_paths = paths
        self.path = paths[0]
        with QSignalBlocker(self.analysis_mode):
            self.analysis_mode.setCurrentIndex(0)
        self.analysis_mode.setVisible(any(p.suffix.lower() != ".csv" for p in paths))
        self.check_files()

    def release(self, keys):
        """Cleanup runs on the existing request worker, after the cancelled POST."""
        if keys:
            api = self.app.api
            def remove():
                for key in keys:
                    api.request("DELETE", PREVIEW + key)
            self.app.work("analysis:release:" + keys[0], remove, lambda _: None)

    def discard_previews(self):
        self.preview_timer.stop()
        if self.transfer:
            self.transfer.cancel()
            self.transfer = None
        self.release(list(self.preview_ids))
        self.preview_ids.clear()
        self.previews.clear()
        self.preview_file.clear()
        self.preview_card.hide()
        self.preview_summary.clear()
        self.preview_notes.clear()
        self.feature_button.hide()
        self.show_key_option()
        self.start_button.setEnabled(False)
        self.cancel_button.setEnabled(False)
        self.progress.hide()

    def check_files(self):
        if not self.selected_paths or self.uploading or self.batch_timer.isActive():
            return
        self.discard_previews()
        self.job = self.job_id = None
        self.result_card.hide()
        self.set_result_controls(False)
        self.set_records([])
        self.records.search.clear()
        self.info.clear()
        self.evaluation.clear()
        self.verticalScrollBar().setValue(0)
        count = len(self.selected_paths)
        self.preview_file.setVisible(count > 1)
        self.preview_file.setEnabled(False)
        self.preview_notes.hide()
        self.preview_status.setProperty("role", "section")
        self.preview_status.style().polish(self.preview_status)
        self.preview_card.show()
        self.path_label.setToolTip("\n".join(str(p) for p in self.selected_paths))
        self.path_label.show()
        self.cancel_button.setEnabled(True)
        self.preview_timer.start(150)
        self.preview_next()

    def preview_next(self):
        index = len(self.previews)
        if index == len(self.selected_paths):
            self.transfer = None
            self.show_key_option()
            self.progress.hide()
            self.preview_file.setEnabled(True)
            invalid = next((i for i, item in enumerate(self.previews) if not item.get("can_start")), None)
            if invalid is not None:
                self.preview_timer.stop()
                self.release(list(self.preview_ids))
                self.preview_ids.clear()
                self.cancel_button.setEnabled(False)
            else:
                self.preview_timer.start(1000)
                self.start_button.setEnabled(True)
            self.preview_file.setCurrentIndex(invalid or 0)
            self.display_preview()
            return

        path = self.selected_paths[index]
        mode = "auto" if path.suffix.lower() == ".csv" else self.analysis_mode.currentData()
        params = dict(filename="Mẫu AWID - " + path.name if path == DEMO_CSV else path.name, analysis_mode=mode)
        limit = self.app.limits.get("csv_upload_bytes" if path.suffix.lower() == ".csv" else "capture_upload_bytes")
        key = uuid.uuid4().hex
        transfer = self.transfer = UploadProgress()
        self.preview_ids.add(key)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.show()
        self.path_label.setText(wrap_long_words(path.name))
        self.preview_status.setText(f"Đang tải file {index + 1}/{len(self.selected_paths)}…")
        self.preview_summary.setText("Chỉ kiểm tra dữ liệu. Chưa chạy AI hoặc tạo phiên phân tích.")
        api = self.app.api

        def send():
            stamp = file_stamp(path)
            item = api.request("POST", PREVIEW + key, params=params, upload=path,
                               max_upload=limit, transfer=transfer)
            if item.get("id") != key or file_stamp(path) != stamp:
                raise ValueError(FILE_CHANGED)
            item["stamp"] = stamp
            item["deadline"] = time.monotonic() + (item.get("expires_in") or 0)
            return item

        def finished(item):
            if self.transfer is not transfer:
                return  # The user replaced this selection or pressed Cancel.
            if not item.get("can_start"):
                self.preview_ids.discard(key)
            self.previews.append(item)
            with QSignalBlocker(self.preview_file):
                self.preview_file.addItem(f"{index + 1}. {path.name} — {item['status']}")
            self.preview_next()

        def failed(exc):
            if self.transfer is transfer:
                self.release([key])
                finished(dict(filename=path.name, reason=str(exc), status="Không tương thích", can_start=False))

        if not self.app.work("analysis:preview:" + key, send, finished, failed):
            failed(ValueError("Dịch vụ chưa sẵn sàng. Hãy chọn lại file sau ít phút."))

    def update_preview_progress(self):
        if self.transfer:
            if not self.transfer.sent:
                return
            size = self.transfer.size
            if self.transfer.sent >= size:
                self.progress.setRange(0, 0)
                self.preview_status.setText(f"Đang kiểm tra file {len(self.previews)+1}/{len(self.selected_paths)}…")
            else:
                self.progress.setValue(int(100 * self.transfer.sent / size))
        elif any(item["deadline"] <= time.monotonic() for item in self.previews):
            self.discard_previews()
            self.path_label.setText("Kết quả kiểm tra đã hết hạn. Hãy chọn lại file.")

    def display_preview(self):
        index = self.preview_file.currentIndex()
        if self.transfer or not 0 <= index < len(self.previews):
            return
        item, path = self.previews[index], self.selected_paths[index]
        size = item.get("size")
        info = "" if size is None else f"  ({number(size)} byte)" if size < MIB else f"  ({size/MIB:.2f} MiB)"
        self.path_label.setText(wrap_long_words(path.name) + info)
        status = item["status"]
        if len(self.previews) > 1:
            valid = sum(bool(value.get("can_start")) for value in self.previews)
            status += f"    {valid}/{len(self.previews)} file có thể phân tích"
        self.preview_status.setText(status)
        role = {"Tương thích": "good", "Không tương thích": "bad"}.get(item["status"], "warn")
        self.preview_status.setProperty("role", role)
        self.preview_status.style().polish(self.preview_status)
        notes = list(item.get("warnings") or [])
        summary = item
        if len(item.get("reason") or "") > 200:
            notes.insert(0, item["reason"])
            summary = dict(item, reason="")
        self.preview_summary.setText(wrap_long_words(preview_text(summary, path.suffix.lower() != ".csv")))
        if item.get("ignored_columns"):
            notes.append(f"Bỏ qua {len(item['ignored_columns'])} cột phụ. Xem tên cột trong chi tiết đặc trưng.")
        if len(self.previews) > 1 and not self.preview_ids:
            notes.append("Chọn lại các file tương thích để phân tích. Mỗi file tạo một phiên riêng.")
        self.preview_notes.setPlainText("\n".join(notes))
        self.preview_notes.setVisible(bool(notes))
        self.feature_button.setVisible(bool(item.get("features")))

    def feature_details(self):
        index = self.preview_file.currentIndex()
        if 0 <= index < len(self.previews) and self.previews[index].get("features"):
            dialog = FeatureDialog(self, self.previews[index])
            dialog.exec()
            dialog.deleteLater()

    def analyze(self):
        if not self.start_button.isEnabled() or not self.previews or self.transfer or self.uploading:
            return
        if not self.app.ready:
            self.app.notify("Ứng dụng đang khởi động. Hãy bấm lại khi AI sẵn sàng.")
            return
        self.cancel_after_upload = False
        key = self.key_dialog() if self.use_key.isChecked() else None
        if self.use_key.isChecked() and not key:
            return
        if not self.preview_ids:
            if key:
                key.clear()
            return
        self.preview_timer.stop()
        self.preview_card.hide()
        self.batch = deque(zip(self.selected_paths, self.previews, strict=True))
        self.previews.clear()
        self.set_queue_busy(True)
        self.submit_next(key)

    def set_queue_busy(self, busy):
        for widget in (self.pick, self.example, self.analysis_mode, self.use_key, self.drop):
            widget.setEnabled(not busy)
        self.cancel_button.setEnabled(busy)
        self.start_button.setEnabled(False)

    def poll_batch(self):
        key = self.active_upload
        if not key:
            return
        def updated(job):
            if key != self.active_upload or job["status"] in ("queued", "running"):
                return
            self.batch_timer.stop()
            self.active_upload = None
            if job.get("error"):
                self.app.error(ValueError(job["filename"] + " — " + job["error"]["message"]))
            self.submit_next()
        self.request("batch", lambda: self.app.api.get("/api/analysis/jobs/" + key), updated)

    def submit_next(self, key=None):
        if not self.batch:
            self.set_queue_busy(False)
            return
        path, item = self.batch.popleft()
        preview_id = item["id"]
        self.preview_ids.discard(preview_id)
        self.path_label.setText(wrap_long_words(path.name))
        self.evaluation.clear()
        self.uploading = True
        self.job = None
        self.job_id = None
        self.set_records([])
        self.metrics.set([None] * 4)
        self.set_result_controls(False)
        self.result_card.show()
        self.progress.show()
        self.message.show()
        self.heading.setStyleSheet("")
        self.heading.setToolTip("")
        self.notices.hide()
        self.report_button.setEnabled(False)
        self.heading.setText("Đang chuẩn bị phân tích…")
        self.message.setText(path.name + (f" / Còn {len(self.batch)} file" if self.batch else ""))
        self.start_button.setEnabled(False)
        self.phase.setText("ĐANG MỞ FILE")
        self.progress.setRange(0, 0)

        def uploaded(value):
            self.uploading = False
            self.choose_job(value["id"])
            if self.cancel_after_upload:
                self.cancel()
            elif self.batch:
                self.active_upload = value["id"]
                self.batch_timer.start()

        def failed(exc):
            if key:
                key.clear()
            self.release([preview_id])
            self.heading.setText("Chưa phân tích được file")
            self.message.setText(str(exc))
            self.progress.hide()
            self.uploading = False
            self.progress.setRange(0, 100)
            self.progress.setValue(0)
            self.phase.setText("KHÔNG THỂ MỞ FILE")
            self.app.error(exc)
            QTimer.singleShot(0, self.submit_next)

        def send():
            if item["deadline"] <= time.monotonic():
                raise ValueError("Kết quả kiểm tra đã hết hạn. Hãy chọn lại file.")
            if not path.is_file() or file_stamp(path) != item["stamp"]:
                raise ValueError(FILE_CHANGED)
            token = None
            if key:
                try:
                    token = self.app.api.request("POST", "/api/network/keys", key)["token"]
                except Exception:
                    raise ValueError("Không tiếp nhận được khóa phiên. Kiểm tra nền tảng và phạm vi.") from None
                finally:
                    key.clear()
            return self.app.api.request("POST", PREVIEW + preview_id + "/start", session_token=token)

        if not self.app.work(
            "analysis:upload",
            send,
            uploaded,
            failed,
        ):
            failed(ValueError("Ứng dụng đang bận. Vui lòng thử lại."))

    def rename_session(self):
        item = self.jobs.current()
        if not item:
            self.app.notify("Chọn một phiên để đổi tên.")
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Đổi tên phiên")
        box = QVBoxLayout(dialog)
        box.addWidget(text("Tên phiên mới. Tên file gốc được giữ nguyên.", "muted", True))
        name = QLineEdit(item.get("name") or item["filename"])
        name.setMaxLength(100)
        box.addWidget(name)
        box.addWidget(dialog_footer(dialog, "Lưu tên", cancel=True))
        size_dialog(dialog, 520, 176)
        if dialog.exec() and name.text().strip():
            body = {"name": name.text().strip()}
            self.request("rename", lambda: self.app.api.request("PATCH", "/api/analysis/jobs/" + item["id"], body),
                         lambda _: self.refresh())
        dialog.deleteLater()

    def show_wireless(self):
        if not self.job or self.job["id"] != self.job_id or self.job["status"] != "complete":
            self.app.error(ValueError("Chọn phiên đã hoàn tất trong Các lần phân tích."))
            return
        from .wireless import WirelessDialog

        dialog = WirelessDialog(self, self.job)
        dialog.exec()
        dialog.deleteLater()

    def filter_rows(self):
        self.criteria = dict(
            comparison=self.comparison.currentData(),
            expected_class_id=self.truth.currentData(),
            class_id=self.predicted.currentData(),
        )
        self.set_records([])
        self.offset = 0
        self.refresh()

    def select_session(self, item):
        if item["id"] != self.job_id and len(self.jobs.selected_rows()) == 1:
            self.choose_job(item["id"], keep_history=True)

    def open_session(self, index):
        if self.editor.editing:
            return
        job = self.jobs.model.rows[self.jobs.proxy.mapToSource(index).row()]
        if self.job and self.job_id == job["id"]:
            self.tabs.setCurrentIndex(0 if self.tabs.isTabVisible(0) else 3)
        else:
            self.choose_job(job["id"])

    def choose_job(self, key, *, keep_history=False):
        if self.uploading or self.batch_timer.isActive():
            return
        if self.transfer or self.previews:
            self.discard_previews()
            self.path_label.hide()
            self.analysis_mode.hide()
            self.use_key.hide()
            self.selected_paths = []
        self.keep_history = keep_history
        self.job_id = key
        self.job = None
        self.set_result_controls(False)
        self.records.search.clear()
        self.evaluation.clear()
        for control in (self.comparison, self.truth, self.predicted):
            control.setCurrentIndex(0)
        self.filter_rows()

    def page_parameters(self):
        return dict(
            super().page_parameters(),
            job_id=self.job_id,
            job_offset=self.job_offset,
            job_query=self.job_query,
            criteria=self.criteria.copy(),
        )

    def load_page(self, limit, offset, job_id, job_offset, criteria, job_query=""):
        api = self.app.api
        jobs = api.get("/api/analysis/jobs", limit=limit, offset=job_offset, session_list="true", q=job_query)
        if not job_id:
            return jobs, None, None
        job = api.get("/api/analysis/jobs/" + job_id)
        records = api.get(
            "/api/detections", job_id=job_id, include_provisional="true", limit=limit, offset=offset, **criteria
        )
        return jobs, job, records

    def received(self, value):
        jobs, job, records = value
        self.job_total = jobs["total"]
        if self.job_offset and self.job_offset >= self.job_total:
            self.job_offset = max(0, (self.job_total - 1) // self.app.page_size * self.app.page_size)
            self.refresh()
            return
        rows = [display_session(item) for item in jobs["items"]]
        self.jobs.set(rows)
        update_pager(self.job_previous, self.job_next, self.job_offset, self.app.page_size, self.job_total)
        self.editor.edit.setEnabled(bool(self.job_total))
        self.tabs.setVisible(bool(job or self.job_total or self.job_query or self.jobs.search.text()))
        if not job:
            return
        if (
            job != self.job
            or self.rendered_criteria != self.criteria
            or self.rendered_colors is not self.app.colors
        ):
            self.render_job(job)
            self.rendered_criteria = self.criteria.copy()
            self.rendered_colors = self.app.colors
        self.set_records(records["items"])
        self.page_info(records)

    def set_records(self, items):
        if items == self.record_items:
            return
        names = tuple(CLASSES.values())
        self.records.set(
            [
                dict(
                    item,
                    truth=names[item["expected_class_id"]]
                    if item.get("expected_class_id") is not None
                    else "—",
                    verdict=comparison_label(item),
                )
                for item in items
            ]
        )
        self.record_items = items.copy()

    def render_job(self, job):
        previous = self.job
        self.job = job
        view = present_analysis(job)
        self.result_card.show()
        self.phase.setText(view.phase.upper() + " · " + view.source[:60])
        self.phase.setToolTip(view.source)
        self.heading.setText(view.heading)
        self.heading.setStyleSheet(f"color:{self.app.colors.get(view.tone, self.app.colors['accent'])}")
        self.set_result_controls(view.can_report, view.can_report and bool(job["summary"].get("metrics")))
        self.review_button.setText(view.action)
        if not self.keep_history and view.can_report and (not previous or previous["status"] != "complete"):
            self.tabs.setCurrentIndex(0)
            if self.app.page == "analysis" and self.viewport().width() < 920:
                QTimer.singleShot(0, lambda: self.ensureWidgetVisible(self.result_card))
        self.message.setText(view.message)
        self.message.setVisible(bool(view.message) and job["status"] not in ("queued", "running"))
        if view.label_check:
            title, *lines = view.label_check.splitlines()
            self.label_check.setText("<br>".join([f"<b>{escape(title)}</b>", *map(escape, lines)]))
        else:
            self.label_check.clear()
        self.label_check.setVisible(bool(view.label_check))
        self.heading.setToolTip(view.guidance)
        self.notices.setVisible(bool(view.notices))
        self.notices.setText("\n".join(view.notices))
        self.metrics.set(view.metrics)
        stats = job.get("summary") or {}
        if view.can_report and stats.get("analysis_mode") != "network":
            counts = stats.get("class_counts") or {}
            self.prediction_chart.set([counts.get(name, 0) for name in LABELS], [name.title() for name in LABELS])
            events = (stats.get("threat_policy") or {}).get("events_created")
            self.result_counts.setText(
                f"Đã phân loại {number(stats.get('predicted_samples'))} mẫu Wi-Fi, "
                f"gồm {number(stats.get('low_confidence_samples'))} mẫu điểm thấp.\n"
                f"Cảnh báo Wi-Fi sau khi gom  {number(events)}    Chi tiết còn lưu  {number(job.get('retained_rows'))}"
            )
        self.report_button.setEnabled(view.can_report)
        summary = evaluation_html(job, self.app.colors)
        if summary != self.evaluation_content or self.evaluation.document().isEmpty():
            self.evaluation.setHtml(summary)
            self.evaluation_content = summary
        self.info.set(job)
        busy = job["status"] in ("running", "queued")
        self.set_queue_busy(busy or bool(self.batch))
        self.network_button.setVisible(job.get("kind") != "csv" and (view.can_report or busy))
        if view.can_report and (job.get("summary") or {}).get("analysis_mode") == "network":
            self.review_button.hide()
            self.wireless_button.hide()
            self.result_counts.hide()
            self.metrics.hide()
            self.tabs.setTabVisible(0, False)
            self.tabs.setTabVisible(self.chart_index, False)
            self.tabs.setCurrentIndex(2)
        self.progress.setVisible(busy)
        self.progress.setRange(0, 0 if busy and view.progress is None else 100)
        if view.progress is not None:
            self.progress.setValue(round(view.progress))

    def search_jobs(self):
        self.job_timer.stop()
        self.job_query = self.jobs.search.text().strip()
        self.job_offset = 0
        self.jobs.table.scrollToTop()
        self.refresh()

    def job_page(self, step):
        self.job_offset = max(0, self.job_offset + step * self.app.page_size)
        self.jobs.table.scrollToTop()
        self.refresh()

    def cancel(self):
        if self.transfer or self.previews:
            self.discard_previews()
            self.path_label.setText("Đã hủy kiểm tra. Hãy chọn file để tiếp tục.")
            self.path_label.setToolTip("")
            self.selected_paths = []
            self.path = None
            self.use_key.hide()
            self.use_key.setChecked(False)
            self.analysis_mode.hide()
            return
        self.batch.clear()
        self.release(list(self.preview_ids))
        self.preview_ids.clear()
        self.batch_timer.stop()
        self.active_upload = None
        if self.uploading:
            self.cancel_after_upload = True
            self.app.notify("Đã bỏ hàng đợi. Phiên đang gửi sẽ được hủy ngay khi máy chủ nhận file.")
            return
        self.set_queue_busy(False)
        job_id = self.job_id
        if job_id:
            self.request(
                "cancel",
                lambda: self.app.api.request("POST", "/api/analysis/jobs/" + job_id + "/cancel", {}),
                lambda _: self.refresh(),
            )

    def delete(self, keys):
        self.delete_items(keys, endpoint="/api/analysis/jobs", noun="phiên", finished=self.deleted)

    def deleted(self, removed):
        if removed:
            self.app.sessions_deleted(removed)
        if self.job_id in removed:
            self.clear_job()
        else:
            self.refresh()

    def clear_job(self):
        self.evaluation.clear()
        self.job_id = None
        self.job = None
        self.set_records([])
        self.metrics.set([None] * 4)
        self.report_button.setEnabled(False)
        self.set_result_controls(False)
        self.result_card.hide()
        self.progress.hide()
        self.info.clear()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.cancel_button.setEnabled(False)
        self.start_button.setEnabled(False)
        self.refresh()

    def report(self):
        if self.job and present_analysis(self.job).can_report:
            self.app.pages["reports"].select_job(self.job_id)
            self.app.navigate("reports")
