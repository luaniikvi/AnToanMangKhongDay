"""File analysis, evaluation and per-sample inspection for the native workspace."""

import re
import sys
import time
import uuid
from collections import deque
from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import QEvent, QSignalBlocker, QTimer, Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QLineEdit,
    QCheckBox,
    QComboBox,
    QDialog,
    QHeaderView,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QSizePolicy,
    QTabWidget,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from backend.app.config import DEMO_CSV, MIB, MODEL_FEATURE_COUNT
from file_manager import ID_TO_LABEL, LABEL_MAPPING

from .api import ApiError, UploadProgress
from .sample_view import SampleDialog as SampleDialog, inspect
from .design import (
    Card,
    Chart,
    ContentTab,
    DataTable,
    Details,
    DropZone,
    ResultsTable,
    button,
    combo,
    text,
    wrap_long_words,
)
from .presentation import (
    CLASSES,
    MODES,
    comparison_label,
    coverage,
    number,
    present_analysis,
    preview_text,
)
from .qt_base import (
    PaginatedPage, TableEditor, choose_file, dialog_footer, disclosure, page_buttons, row, size_dialog, update_pager,
)

LABELS = tuple(ID_TO_LABEL.values())
PREVIEW = "/api/analysis/preview/"
BAD_EXTENSION = "Định dạng không được hỗ trợ. Vui lòng chọn file CSV, PCAP hoặc PCAPNG."
FILE_CHANGED = "Tệp đã thay đổi sau khi kiểm tra. Chọn lại tệp để kiểm tra phiên bản mới."


def file_stamp(path):
    info = path.stat()
    return info.st_size, info.st_mtime_ns, info.st_ino


SESSION_COLUMNS = [
    ("filename", "Tên phiên", 206, 11),
    ("ssid", "Tên Wi-Fi", 132, 6),
    ("session_date", "Ngày", 105, 1),
    ("session_time", "Giờ", 85, 1),
    ("mode", "Nguồn", 142, 1),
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


def evaluation_html(job, colors, *, links=False):
    if job["status"] != "complete":
        return "Chỉ đánh giá phiên hoàn tất."
    m = (job.get("summary") or {}).get("metrics")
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
        f"Đúng {correct}    Sai {n - correct}    FP (Normal → bất thường) {sum(a[0][1:])}    FN (bất thường → Normal) {sum(r[0] for r in a[1:])}",
        "FP và FN gộp so sánh Normal với ba nhóm bất thường. Bảng từng lớp so sánh mỗi lớp với các lớp còn lại.",
        f"Bộ lọc áp dụng cho {number(job.get('retained_rows'))} dòng lưu. Nhãn từ tệp, chưa xác minh độc lập.",
    ]

    def table(headers, records, matrix=False):
        output = ['<table width="100%" cellspacing="2" cellpadding="5"><tr>']
        output.extend(f'<th bgcolor="{colors["selected"]}">{escape(name)}</th>' for name in headers)
        output.append("</tr>")
        for i, values in enumerate(records):
            output.append("<tr>")
            for j, value in enumerate(values):
                color = colors["text"]
                content = escape(str(value))
                if matrix and j and value:
                    color = colors["good" if i == j - 1 else "warn"]
                    if links:
                        truth, prediction = LABEL_MAPPING[m["class_order"][i]], LABEL_MAPPING[m["class_order"][j-1]]
                        content = f'<a style="color:{color}" href="matrix:{truth}/{prediction}">{content}</a>'
                output.append(f'<td align="center" style="color:{color}">{content}</td>')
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
        + "<p><b>Ma trận nhầm lẫn</b> · Hàng là nhãn gốc, cột là dự đoán.</p>"
        + ("Chọn ô khác 0 để tra các dòng còn lưu." if links else "")
        + confusion
        + "<p><b>Chỉ số từng lớp</b></p>"
        + scores
        + "<p>Dấu — chỉ tỷ lệ chưa xác định vì mẫu số bằng 0. Khi tính trung bình, bộ đánh giá dùng 0 cho các tỷ lệ này.</p>"
    )


def label(index):
    return LABELS[index].title() if index is not None else "—"


class AnalysisCard(Card):
    """A splitter otherwise squeezes wrapped labels into single-line heights."""

    def minimumSizeHint(self):
        size = super().minimumSizeHint()
        size.setHeight(max(size.height(), self.heightForWidth(self.width())))
        return size

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if event.size().width() != event.oldSize().width():
            self.updateGeometry()


class ResultCard(AnalysisCard):
    def sizeHint(self):
        # With only the results pane visible, the default splitter hint reserves
        # the height of lines wrapped at an artificially narrow width.
        return self.minimumSizeHint()


class FeatureDialog(QDialog):
    def __init__(self, parent, item):
        super().__init__(parent)
        self.setWindowTitle("Chi tiết đặc trưng")
        shell = QVBoxLayout(self)
        viewport = QScrollArea()
        viewport.setWidgetResizable(True)
        contents = QWidget()
        viewport.setWidget(contents)
        shell.addWidget(viewport)
        layout = QVBoxLayout(contents)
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
        shell.addWidget(dialog_footer(self))
        size_dialog(self, 1280, 660)


class Analysis(PaginatedPage):
    def __init__(self, app):
        super().__init__(
            app,
            "analysis",
            "Phân tích tệp",
            "Chọn tệp, xem kết quả kiểm tra tương thích rồi bấm Bắt đầu phân tích.",
        )
        self.job_id = None
        self.job = None
        self.keep_history = False
        self.browse_sessions = False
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
        self.source = self.source_card()
        self.add_split(self.source, self.create_preview_card(), self.create_result_card()).setSizes([440, 560, 560])
        self.add_result_tabs()
        self.set_result_controls(False)
        self.tabs.hide()
        self.finish()

    def source_card(self):
        source = AnalysisCard("Chọn dữ liệu")
        pick = button("Chọn tệp", self.choose, "upload")
        self.source_head = source.box.itemAt(0).widget()
        heading = row(self.source_head)
        heading.addStretch()
        heading.addWidget(pick)
        source.box.insertLayout(0, heading)
        self.drop = DropZone(compact=True)
        self.drop.dropped.connect(self.set_files)
        self.drop.clicked.connect(self.choose)
        source.box.addWidget(self.drop)
        self.example = button("Mẫu AWID có nhãn", self.try_example, "analysis")
        self.example.setVisible(DEMO_CSV.is_file())
        source.box.addWidget(self.example, 0, Qt.AlignmentFlag.AlignLeft)
        self.path_label = text("", "muted", True)
        self.path_label.hide()
        self.example.setToolTip("Tệp AWID có nhãn gốc. Phiên mẫu được lưu trong lịch sử.")
        source.box.addWidget(self.path_label)
        self.analysis_mode = combo([("Tự nhận diện", "auto"), ("Chỉ TCP/IP", "network"), ("Chỉ Wi-Fi (AWID 2)", "wireless")])
        self.analysis_mode.setToolTip("Tự kết hợp Wi-Fi và TCP/IP khi bản ghi hỗ trợ cả hai.")
        self.advanced = disclosure("Phương pháp phân tích", self.analysis_mode)
        source.box.addWidget(self.advanced)
        source.box.addWidget(self.analysis_mode)
        self.advanced.hide()
        self.source_help = text(
            f"CSV hoặc {MODEL_FEATURE_COUNT} đặc trưng; PCAP/PCAPNG tự tách Wi-Fi và TCP/IP.", "muted", True)
        source.box.addWidget(self.source_help)
        self.use_key = QCheckBox("Dùng khóa phiên Wi-Fi đã được cấp phép")
        self.use_key.hide()
        source.box.addWidget(self.use_key)
        self.analysis_mode.currentIndexChanged.connect(self.check_files)
        self.path_label.setTextFormat(Qt.TextFormat.PlainText)
        self.start_button = button("Bắt đầu phân tích", self.analyze, "play", "primary")
        self.cancel_button = button("Hủy tác vụ", self.cancel, "stop")
        self.start_button.setEnabled(False)
        self.cancel_button.setEnabled(False)
        self.start_button.hide()
        self.cancel_button.hide()
        actions = row(self.start_button, self.cancel_button)
        actions.addStretch()
        source.box.addLayout(actions)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 100)
        self.progress.hide()
        source.box.addWidget(self.progress)
        return source

    def create_preview_card(self):
        card = self.preview_card = AnalysisCard("Kiểm tra tương thích")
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
        self.preview_notes.setMaximumHeight(184)
        self.preview_more = disclosure("Chi tiết kiểm tra và lưu ý", self.preview_notes)
        self.feature_button = button("Bảng đặc trưng", self.feature_details, "list")
        for widget in (self.preview_file, self.preview_status, self.preview_summary, self.preview_more, self.preview_notes):
            card.box.addWidget(widget)
        card.box.addWidget(self.feature_button, 0, Qt.AlignmentFlag.AlignLeft)
        card.box.addStretch()
        return card

    def create_result_card(self):
        result = ResultCard()
        self.result_card = result
        result.hide()
        result.box.setContentsMargins(16, 12, 16, 12)
        result.box.setSpacing(8)
        self.phase = text("", "muted", True)
        self.phase.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.phase.installEventFilter(self)
        self.heading = text("", "section", True)
        self.message = text("", None, True)
        self.new_file = button("Tệp mới", self.choose, "folder")
        self.report_button = button("Tạo báo cáo", self.report, "reports")
        self.report_button.setEnabled(False)
        title = row(self.phase, self.new_file, self.report_button)
        title.setStretch(0, 1)
        result.box.addLayout(title)
        result.box.addWidget(self.heading)
        self.result_counts = text("", None, True)
        result.box.addWidget(self.result_counts)
        self.review_button = button("Xem từng dòng", self.review, "filter")
        self.wireless_button = button("Khung Wi-Fi", self.show_wireless, "live")
        self.wireless_button.setToolTip("Xem gói tin và điểm phát Wi-Fi của phiên này")
        self.network_button = button("Lưu lượng mạng", self.open_network, "network")
        self.network_button.setToolTip("Xem gói mạng, DNS và bảo mật Wi-Fi của phiên này")
        self.network_button.hide()
        self.summary_details = QWidget()
        detail = QVBoxLayout(self.summary_details)
        detail.setContentsMargins(0, 0, 0, 0)
        detail.setSpacing(8)
        detail.addWidget(self.message)
        self.label_check = text("", None, True)
        self.label_check.setTextFormat(Qt.TextFormat.RichText)
        detail.addWidget(self.label_check)
        self.notices = text("", "muted", True)
        detail.addWidget(self.notices)
        self.summary_more = disclosure("Lưu ý", self.summary_details)
        actions = row(self.review_button, self.wireless_button, self.network_button)
        actions.setSpacing(8)
        actions.addStretch()
        actions.addWidget(self.summary_more)
        result.box.addLayout(actions)
        result.box.addWidget(self.summary_details)
        return result

    def add_result_tabs(self):
        self.tabs = QTabWidget()
        self.tabs.setUsesScrollButtons(True)
        self.box.addWidget(self.tabs)
        details = ContentTab()
        detail_box = details.box
        detail_box.setContentsMargins(0, 8, 0, 0)
        detail_box.setSpacing(8)
        self.comparison = combo(
            [
                ("Tất cả mẫu", None),
                ("Dự đoán đúng", "correct"),
                ("Dự đoán sai", "wrong"),
                ("Báo nhầm · FP", "fp"),
                ("Bỏ sót · FN", "fn"),
                ("Flooding → Normal", "flood_miss"),
            ]
        )
        choices = [(key.title(), LABEL_MAPPING[key]) for key in CLASSES]
        self.truth = combo([("Nhãn gốc", None)] + [("Gốc · " + name, value) for name, value in choices])
        self.predicted = combo([("Mọi nhãn AI", None), ("AI đánh dấu", "flagged")] + choices)
        self.quality = combo([("Mọi chất lượng", None), ("Điểm thấp", "low_confidence"),
                              ("Thiếu dữ liệu", "insufficient_data"), ("Đủ điểm", "predicted")])
        self.predicted.setToolTip("Lọc theo dự đoán, độc lập với nhãn gốc trong tệp.")
        self.row_filters = (self.comparison, self.truth, self.predicted, self.quality)
        for control in self.row_filters:
            control.activated.connect(self.filter_rows)
        self.criteria = {}
        self.rendered_criteria = None
        self.rendered_colors = None
        self.record_items = []
        detail_box.addLayout(row(self.comparison, self.truth, self.predicted, self.quality))
        self.explain_button = button("Giải thích dự đoán", self.explain_row, "model", "primary")
        self.explain_button.setEnabled(False)
        self.matches = text("", "muted")
        self.matches.setToolTip("Số mẫu còn lưu theo bộ lọc của phiên, trước khi tìm trong trang.")
        self.records = ResultsTable(
            [
                ("source_row", "Dòng / gói", 100, 1),
                ("truth", "Nhãn gốc", 115, 2),
                ("predicted_label", "AI dự đoán", 135, 3),
                ("verdict", "Đối chiếu", 124, 2),
                ("prediction_score", "Điểm AI", 88, 1),
                ("status", "Chất lượng", 162, 3),
                ("mode", "Nguồn", 142, 2),
                ("available_features", f"Có / {MODEL_FEATURE_COUNT}", 84, 1),
            ],
            empty="Không có dòng phù hợp trong phần đã lưu.",
            page_viewport=self.viewport(),
            visible_rows=20,
        )
        # This is a local filter. Keep its scope visible next to the match count.
        self.records.layout().removeWidget(self.records.search)
        detail_box.addLayout(row(self.records.search, self.matches, self.explain_button))
        detail_box.addWidget(self.records)
        self.records.table.activated.connect(self.explain_row)
        self.records.table.selectionModel().selectionChanged.connect(
            lambda *_: self.explain_button.setEnabled(bool(self.records.current())))
        detail_box.addWidget(text(
            f"Có / {MODEL_FEATURE_COUNT} là số đặc trưng quan sát được. Điểm AI chưa hiệu chỉnh, "
            "không cho biết xác suất bị tấn công.",
            "muted", True))
        self.pager(detail_box, self.page)
        self.tabs.addTab(details, "Chi tiết kết quả")
        self.evaluation = QTextBrowser()
        self.evaluation.setOpenLinks(False)
        self.evaluation.anchorClicked.connect(self.open_matrix_cell)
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
        self.job_status = combo([("Mọi trạng thái", None), ("Hoàn tất", "complete"), ("Đang chờ", "queued"),
                                 ("Đang phân tích", "running"), ("Đã hủy", "cancelled"), ("Thất bại", "failed")])
        self.job_status.currentIndexChanged.connect(self.search_jobs)
        self.session_range = text("Đang đọc danh sách phiên…", "muted", True)
        history.box.addLayout(row(self.job_status, self.session_range))
        self.jobs = ResultsTable(
            SESSION_COLUMNS,
            "Không có phiên phù hợp.",
            self.viewport(),
            color_by="status",
            visible_rows=20,
            local_search=False,
        )
        self.jobs.search.setMaxLength(128)
        self.jobs.search.setPlaceholderText("Tìm tên tệp, tên Wi-Fi hoặc ngày giờ…")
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
        self.source.setVisible(not complete)
        self.new_file.setVisible(complete)
        if not complete:
            self.network_button.hide()
            self.label_check.clear()
            self.label_check.hide()
        for control in (self.review_button, self.report_button, self.wireless_button, self.summary_more):
            control.setVisible(complete)
        self.summary_details.setVisible(not complete or self.summary_more.isChecked())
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
        hint = "Chưa có nhãn gốc để kiểm chứng dự đoán."
        if labeled:
            hint = (
                "Mô hình xếp các dòng có nhãn tấn công vào nhóm bình thường."
                if self.criteria.get("comparison") in ("fn", "flood_miss")
                else "So sánh nhãn gốc trong tệp với cột AI dự đoán."
            )
        self.tabs.setTabToolTip(0, hint + " Nhấp đúp một dòng để xem giải thích.")

    def try_example(self):
        if not DEMO_CSV.is_file():
            self.app.error(ValueError("Không tìm thấy tệp mẫu. Chọn một tệp khác trên máy."))
            return
        self.set_file(DEMO_CSV)

    def review(self):
        if not self.job or self.job_id != self.job["id"]:
            return
        view = present_analysis(self.job)
        self.records.search.clear()
        self.comparison.setCurrentIndex(self.comparison.findData(view.comparison) if view.comparison else 0)
        self.truth.setCurrentIndex(0)
        self.quality.setCurrentIndex(0)
        self.predicted.setCurrentIndex(
            self.predicted.findData(view.predicted_class) if view.predicted_class is not None
            else self.predicted.findData("flagged") if not view.comparison and view.metrics[2] else 0
        )
        self.tabs.setCurrentIndex(0)
        self.filter_rows()
        self.show_results()

    def show_results(self):
        def align():
            if self.tabs.isVisible():
                self.verticalScrollBar().setValue(self.tabs.mapTo(self.content, self.tabs.rect().topLeft()).y())
        QTimer.singleShot(0, self, align)

    def open_matrix_cell(self, url):
        match = re.fullmatch(r"matrix:([0-3])/([0-3])", url.toString())
        if not match or not self.job or self.job_id != self.job["id"]:
            return
        truth, predicted = map(int, match.groups())
        self.records.search.clear()
        self.comparison.setCurrentIndex(0)
        self.quality.setCurrentIndex(0)
        self.truth.setCurrentIndex(self.truth.findData(truth))
        self.predicted.setCurrentIndex(self.predicted.findData(predicted))
        self.tabs.setCurrentIndex(0)
        self.filter_rows()
        self.show_results()

    def explain_row(self):
        item = self.records.current()
        return inspect(self, item, current=self.records.current)

    def open_sessions(self, completed=False):
        """Reuse the single session table, including its server-side filters."""
        self.browse_sessions = True
        self.keep_history = True
        if completed:
            self.jobs.search.clear()
        with QSignalBlocker(self.job_status):
            self.job_status.setCurrentIndex(self.job_status.findData("complete") if completed else 0)
        self.tabs.show()
        self.tabs.setCurrentIndex(2)
        self.search_jobs()
        self.show_results()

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
            self.app.notify("Chờ phân tích xong hoặc hủy tác vụ trước khi chọn thêm tệp.")
            return
        if not paths:
            return
        self.discard_previews()
        self.selected_paths = []
        self.path = None
        self.path_label.hide()
        self.advanced.setChecked(False)
        self.advanced.hide()
        self.use_key.hide()
        self.use_key.setChecked(False)
        paths = [Path(p) for p in paths]
        if all(p.suffix.lower() not in (".csv", ".pcap", ".pcapng") for p in paths):
            self.app.error(ValueError(BAD_EXTENSION))
            return
        if len(paths) > 16:
            self.app.error(ValueError("Mỗi lần có thể kiểm tra tối đa 16 tệp."))
            return
        self.selected_paths = paths
        self.browse_sessions = False
        self.path = paths[0]
        with QSignalBlocker(self.analysis_mode):
            self.analysis_mode.setCurrentIndex(0)
        self.advanced.setVisible(any(p.suffix.lower() in (".pcap", ".pcapng") for p in paths))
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
        self.source_help.show()
        self.preview_summary.clear()
        self.preview_more.setChecked(False)
        self.preview_more.hide()
        self.preview_notes.clear()
        self.feature_button.hide()
        self.show_key_option()
        self.start_button.setEnabled(False)
        self.cancel_button.setEnabled(False)
        self.start_button.hide()
        self.cancel_button.hide()
        self.progress.hide()

    def check_files(self):
        if not self.selected_paths or self.uploading or self.batch_timer.isActive():
            return
        self.discard_previews()
        self.start_button.setText("Bắt đầu phân tích")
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
        self.source_help.hide()
        self.path_label.setToolTip("<qt>" + "<br>".join(escape(p.name) for p in self.selected_paths) + "</qt>")
        self.path_label.show()
        self.start_button.show()
        self.cancel_button.show()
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
            if not self.preview_ids:
                self.preview_timer.stop()
                self.cancel_button.setEnabled(False)
            else:
                self.preview_timer.start(1000)
                if invalid is not None:
                    self.start_button.setText(f"Phân tích {len(self.preview_ids)} tệp hợp lệ")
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
        self.path_label.setText(self.compact_name(path.name))
        self.preview_status.setText(f"Đang tải tệp {index + 1}/{len(self.selected_paths)}…")
        self.preview_summary.setText("Chỉ kiểm tra dữ liệu. Chưa chạy AI hoặc tạo phiên phân tích.")
        api = self.app.api
        local_size = None

        def send():
            nonlocal local_size
            if path.suffix.lower() not in (".csv", ".pcap", ".pcapng"):
                raise ValueError(BAD_EXTENSION)
            if not path.is_file():
                raise ValueError("Không tìm thấy tệp. Chọn lại tệp còn lưu trên máy.")
            stamp = file_stamp(path)
            local_size = stamp[0]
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
                finished(dict(filename=path.name, reason=str(exc), status="Không tương thích",
                              size=local_size, can_start=False))

        if not self.app.work("analysis:preview:" + key, send, finished, failed):
            failed(ValueError("Dịch vụ chưa sẵn sàng. Chọn lại tệp sau ít phút."))

    def update_preview_progress(self):
        if self.transfer:
            if not self.transfer.sent:
                return
            size = self.transfer.size
            if self.transfer.sent >= size:
                self.progress.setRange(0, 0)
                self.preview_status.setText(f"Đang kiểm tra tệp {len(self.previews)+1}/{len(self.selected_paths)}…")
            else:
                self.progress.setValue(int(100 * self.transfer.sent / size))
        elif any(item["deadline"] <= time.monotonic() for item in self.previews if item.get("can_start")):
            self.discard_previews()
            self.path_label.setText("Kết quả kiểm tra đã hết hạn. Chọn lại tệp.")

    def display_preview(self):
        index = self.preview_file.currentIndex()
        if self.transfer or not 0 <= index < len(self.previews):
            return
        item, path = self.previews[index], self.selected_paths[index]
        self.preview_file.setToolTip("<qt>" + escape(wrap_long_words(path.name)) + "</qt>")
        size = item.get("size")
        info = "" if size is None else f"  ({number(size)} byte)" if size < MIB else f"  ({size/MIB:.2f} MiB)"
        self.path_label.setText(self.compact_name(path.name) + info)
        status = item["status"]
        if len(self.previews) > 1:
            valid = sum(bool(value.get("can_start")) for value in self.previews)
            status += f"    {valid}/{len(self.previews)} tệp có thể phân tích"
        self.preview_status.setText(status)
        role = {"Tương thích": "good", "Không tương thích": "bad"}.get(item["status"], "warn")
        self.preview_status.setProperty("role", role)
        self.preview_status.style().polish(self.preview_status)
        capture = path.suffix.lower() != ".csv"
        notes = [preview_text(item, capture), *(item.get("warnings") or [])]
        facts = [item.get("format")]
        if item.get("can_start"):
            if not capture:
                branch = "AI Wi-Fi · LightGBM AWID 2"
                if item.get("layout") == "features" and item.get("mapped_count") == MODEL_FEATURE_COUNT:
                    branch += f" · {MODEL_FEATURE_COUNT} cột đầu vào"
            elif self.analysis_mode.currentData() == "network" or item.get("mapped_count") == 0:
                branch = "Chỉ TCP/IP và DNS"
            elif item.get("mapped_count") is None:
                branch = "Chưa xác định được nhánh phân tích"
            elif item.get("checked_samples") == 0:
                branch = "Chưa thấy khung Wi-Fi phù hợp trong phần đã kiểm tra"
            elif self.analysis_mode.currentData() == "wireless":
                branch = "Chỉ Wi-Fi · AWID 2"
            else:
                branch = "Wi-Fi · Thêm TCP/IP và DNS nếu có dữ liệu"
            if item.get("checked_rows") is not None:
                checked = number(item["checked_rows"])
                if item.get("total_rows") is not None:
                    checked += "/" + number(item["total_rows"])
                prefix = "Đã kiểm tra" if item.get("complete_scan") else "Đã xem trước"
                facts.append(f"{prefix} {checked} {'gói' if capture else 'dòng'}")
            if item.get("has_labels") is not None:
                facts.append("Có nhãn gốc" if item["has_labels"] else "Không có nhãn gốc")
            if item.get("missing_count") and (item.get("mapped_count") or not capture):
                facts.append(f"Thiếu {number(item['missing_count'])} trường đầu vào")
            if capture and item.get("mapped_count") and item.get("checked_samples") == 0:
                facts.append("Chưa thấy mẫu Wi-Fi trong phần đã kiểm tra")
            caption = branch + "\n" + " · ".join(filter(None, facts))
        else:
            # Keep the reason visible. Long decoder errors remain available in full below.
            reason = item.get("reason") or ""
            if len(reason) > 240:
                reason = reason[:240].rstrip() + "…"
            caption = "\n".join(filter(None, [*facts, reason]))
            if notes[0] == caption:
                notes.pop(0)
        self.preview_summary.setText(wrap_long_words(caption.strip()))
        if item.get("ignored_columns"):
            notes.append(f"Bỏ qua {len(item['ignored_columns'])} cột phụ. Xem tên cột trong chi tiết đặc trưng.")
        if len(self.previews) > 1 and 0 < len(self.preview_ids) < len(self.previews):
            notes.append("Chỉ chạy các tệp hợp lệ. Mỗi tệp tạo một phiên riêng.")
        detail = "\n".join(filter(None, notes))
        self.preview_notes.setPlainText(detail)
        self.preview_more.setVisible(bool(detail))
        self.preview_more.setChecked(False)
        self.preview_notes.hide()
        self.feature_button.setVisible(bool(item.get("features")))

    def compact_name(self, name):
        # Preserve the suffix in both orientations. The tooltip keeps the full name.
        metrics = self.path_label.fontMetrics()
        return wrap_long_words(metrics.elidedText(name, Qt.TextElideMode.ElideMiddle,
                                                  max(160, self.path_label.width() - 8)))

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
        self.batch = deque((path, item) for path, item in zip(self.selected_paths, self.previews, strict=True)
                           if item.get("can_start") and item.get("id") in self.preview_ids)
        self.previews.clear()
        self.set_queue_busy(True)
        self.submit_next(key)

    def set_queue_busy(self, busy):
        for widget in (self.example, self.analysis_mode, self.use_key, self.drop, self.new_file):
            widget.setEnabled(not busy)
        self.cancel_button.setEnabled(busy)
        self.start_button.setVisible(busy)
        self.cancel_button.setVisible(busy)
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
        self.path_label.setText(self.compact_name(path.name))
        self.evaluation.clear()
        self.uploading = True
        self.job = None
        self.job_id = None
        self.set_records([])
        self.set_result_controls(False)
        self.result_card.show()
        self.progress.show()
        self.message.show()
        self.heading.setStyleSheet("")
        self.heading.setToolTip("")
        self.notices.hide()
        self.report_button.setEnabled(False)
        self.heading.setText("Đang chuẩn bị phân tích…")
        self.message.setText(self.compact_name(path.name) + (f" / Còn {len(self.batch)} tệp" if self.batch else ""))
        self.start_button.setEnabled(False)
        self.phase.setText("Đang mở tệp")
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
            self.heading.setText("Chưa phân tích được tệp")
            self.message.setText(str(exc))
            self.progress.hide()
            self.uploading = False
            self.progress.setRange(0, 100)
            self.progress.setValue(0)
            self.phase.setText("Không thể mở tệp")
            self.app.error(exc)
            QTimer.singleShot(0, self, self.submit_next)

        def send():
            if item["deadline"] <= time.monotonic():
                raise ValueError("Kết quả kiểm tra đã hết hạn. Chọn lại tệp.")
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
        box.addWidget(text("Tên phiên mới. Tên tệp gốc được giữ nguyên.", "muted", True))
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
        predicted = self.predicted.currentData()
        self.criteria = dict(
            comparison=self.comparison.currentData(),
            expected_class_id=self.truth.currentData(),
            class_id=None if predicted == "flagged" else predicted,
            flagged=predicted == "flagged",
            status=self.quality.currentData(),
        )
        self.set_records([])
        self.matches.setText("Đang đọc…")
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

    def open_network(self):
        network = self.app.pages["network"]
        if self.job_id and network.job_id == self.job_id and network.updated_at:
            self.app.navigate("network")
        else:
            network.open_session(self.job_id)

    def choose_job(self, key, *, keep_history=False, resume=False):
        if self.uploading or self.batch_timer.isActive():
            self.app.notify("Đang xử lý lô tệp. Chờ hoàn tất hoặc hủy trước khi mở phiên khác.")
            return False
        if (resume and key == self.job_id and self.job and self.job.get("id") == key
                and self.job["status"] == "complete" and not self.transfer and not self.previews):
            self.keep_history = False
            self.tabs.setCurrentIndex(0)
            return True
        if self.transfer or self.previews:
            self.discard_previews()
        self.advanced.setChecked(False)
        self.advanced.hide()
        self.use_key.hide()
        self.selected_paths = []
        self.path_label.hide()
        self.result_card.hide()
        self.info.clear()
        self.keep_history = keep_history
        self.job_id = key
        self.job = None
        self.set_result_controls(False)
        self.records.search.clear()
        self.evaluation.clear()
        for control in self.row_filters:
            control.setCurrentIndex(0)
        self.filter_rows()

    def page_parameters(self):
        return dict(
            super().page_parameters(),
            job_id=self.job_id,
            job_offset=self.job_offset,
            job_query=self.job_query,
            job_status=self.job_status.currentData(),
            criteria=self.criteria.copy(),
        )

    def load_page(self, limit, offset, job_id, job_offset, criteria, job_query="", job_status=None):
        api = self.app.api
        jobs = api.get("/api/analysis/jobs", limit=limit, offset=job_offset, session_list="true",
                       q=job_query, status=job_status)
        if not job_id:
            return jobs, None, None
        try:
            job = api.get("/api/analysis/jobs/" + job_id)
        except ApiError as exc:
            if exc.status == 404:
                return jobs, {"id": job_id, "gone": True}, None
            raise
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
        # Refreshes may replace a selected row. Only an explicit selection opens a session.
        with QSignalBlocker(self.jobs):
            self.jobs.set(rows)
        self.session_range.setText(
            f"Phiên {number(self.job_offset + 1)}–{number(self.job_offset + len(rows))} / {number(self.job_total)}"
            if rows else "Không có phiên phù hợp.")
        update_pager(self.job_previous, self.job_next, self.job_offset, self.app.page_size, self.job_total)
        self.editor.edit.setEnabled(bool(self.job_total))
        self.tabs.setVisible(bool(job or self.job_total or self.job_query or self.jobs.search.text()
                                  or self.browse_sessions or self.job_status.currentData()))
        if not job or job["id"] != self.job_id:
            return
        if job.get("gone"):
            self.clear_job()
            self.app.notify("Phiên đã chọn không còn lưu. Chọn một phiên khác trong Các lần phân tích.")
            return
        if records["offset"] and records["offset"] >= records["total"]:
            self.offset = max(0, (records["total"] - 1) // records["limit"] * records["limit"])
            self.refresh()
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
        self.matches.setText(
            f"{number(records['offset'] + 1)}–{number(records['offset'] + len(records['items']))}"
            f" / {number(records['total'])} mẫu đã lưu"
            if records["items"] else "Không có mẫu phù hợp")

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
        self.explain_button.setEnabled(bool(self.records.current()))

    def eventFilter(self, watched, event):
        if (event.type() in (QEvent.Type.Resize, QEvent.Type.FontChange)
                and watched is getattr(self, "phase", None) and self.job):
            self.fit_phase()
        return super().eventFilter(watched, event)

    def fit_phase(self):
        """Keep source and session visible even for long Unicode file names."""
        caption, filename = self.phase_parts
        metrics = self.phase.fontMetrics()
        width = self.phase.contentsRect().width()
        line = caption + " · " + filename if filename else caption
        if filename and metrics.horizontalAdvance(line) > width:
            line = caption + "\n" + metrics.elidedText(filename, Qt.TextElideMode.ElideMiddle, width)
        self.phase.setText(line)

    def render_job(self, job):
        previous = self.job
        self.job = job
        view = present_analysis(job)
        stats = job.get("summary") or {}
        network_only = stats.get("analysis_mode") == "network"
        phase = "Kết quả phân tích" if view.can_report else view.phase
        mode = MODES.get(job.get("mode"), "Nguồn chưa xác định")
        self.phase_parts = f"{phase} · {mode} · Phiên {job['id'][:8]}", job.get("filename") or ""
        self.result_card.show()
        self.fit_phase()
        self.phase.setToolTip(escape(f"{view.phase} · {view.source} · {job['id']}"))
        self.heading.setText(view.heading)
        self.heading.setStyleSheet(f"color:{self.app.colors.get(view.tone, self.app.colors['accent'])}")
        if not previous or previous["id"] != job["id"]:
            self.summary_more.setChecked(False)
        self.set_result_controls(view.can_report, view.can_report and bool(stats.get("metrics")))
        if view.comparison:
            action = "Lọc bỏ sót" if view.comparison == "fn" else "Lọc dự đoán sai"
        elif view.predicted_class is not None:
            action = "Lọc " + label(view.predicted_class)
        else:
            action = "AI đánh dấu" if view.metrics[2] else "Xem tất cả"
        self.review_button.setText(action)
        self.review_button.setToolTip(view.action)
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
        if view.can_report and not network_only:
            counts = stats.get("class_counts") or {}
            complete = all(counts.get(name) is not None for name in LABELS)
            self.prediction_chart.set([counts[name] for name in LABELS] if complete else [],
                                      [name.title() for name in LABELS])
            events = (stats.get("threat_policy") or {}).get("events_created")
            total, normal, flagged, missing = map(number, view.metrics)
            classified = number(stats.get("predicted_samples"))
            wifi = number(stats.get("wireless_samples", stats.get("samples")))
            unit = "dòng" if job.get("kind") == "csv" else "gói"
            self.result_counts.setText(
                f"Đọc {total} {unit} · Phân loại {classified}/{wifi} mẫu Wi-Fi · Bình thường {normal}"
                f" · AI đánh dấu {flagged}\n"
                f"Thiếu dữ liệu {missing} · Điểm thấp {number(stats.get('low_confidence_samples'))}"
                f" · Cảnh báo Wi-Fi đã nhóm {number(events)} · Còn lưu {number(job.get('retained_rows'))} mẫu"
            )
        self.report_button.setEnabled(view.can_report)
        summary = evaluation_html(job, self.app.colors, links=True)
        if summary != self.evaluation_content or self.evaluation.document().isEmpty():
            self.evaluation.setHtml(summary)
            self.evaluation_content = summary
        self.info.set(job)
        busy = job["status"] in ("running", "queued")
        self.set_queue_busy(busy or bool(self.batch))
        self.network_button.setVisible(job.get("kind") != "csv" and (view.can_report or busy))
        self.wireless_button.setVisible(view.can_report and job.get("kind") != "csv")
        if view.can_report and network_only:
            self.review_button.hide()
            self.wireless_button.hide()
            self.result_counts.hide()
            self.summary_more.hide()
            self.summary_details.show()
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
            self.path_label.setText("Đã hủy kiểm tra. Chọn tệp để tiếp tục.")
            self.path_label.setToolTip("")
            self.selected_paths = []
            self.path = None
            self.use_key.hide()
            self.use_key.setChecked(False)
            self.advanced.setChecked(False)
            self.advanced.hide()
            return
        self.batch.clear()
        self.release(list(self.preview_ids))
        self.preview_ids.clear()
        self.batch_timer.stop()
        self.active_upload = None
        if self.uploading:
            self.cancel_after_upload = True
            self.app.notify("Đã bỏ hàng đợi. Phiên đang gửi sẽ được hủy khi máy chủ nhận tệp.")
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
