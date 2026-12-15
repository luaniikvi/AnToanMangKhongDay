"""File analysis, evaluation and per-sample inspection for the native workspace."""

from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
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

from .design import (
    Bar,
    Card,
    ContentTab,
    DataTable,
    Details,
    DropZone,
    Metrics,
    ResultsTable,
    button,
    combo,
    text,
)
from .presentation import (
    CLASS_FULL,
    CLASSES,
    cell,
    comparison_label,
    present_analysis,
    sample_summary,
)
from .qt_base import PaginatedPage, TableEditor, choose_file, dialog_footer, page_buttons, row, size_dialog, update_pager

LABELS = tuple(CLASSES)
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
    return dict(item, ssid=item.get("ssid") or "Không xác định",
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
        return "Có nhãn nhưng không có dự đoán đủ dữ liệu để đối chiếu."
    a = m["confusion_matrix_true_rows_predicted_columns"]
    correct = sum(line[i] for i, line in enumerate(a))
    weighted = sum(c["support"] * c["f1"] for c in m["per_class"]) / n
    lines = [
        f"Toàn file · đánh giá {n}/{m['labeled_rows']} dòng có nhãn · gồm dự đoán điểm thấp",
        f"Accuracy {m['accuracy']:.2%}     Macro-F1 {m['macro_f1']:.2%}     Weighted-F1 {weighted:.2%}",
        f"Đúng {correct}    Sai {n - correct}    FP (Normal → tấn công) {sum(a[0][1:])}    FN (tấn công → Normal) {sum(r[0] for r in a[1:])}",
        f"Flooding → Normal   {a[1][0]} / {sum(a[1])} dòng Flooding",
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
    scores = table(
        ["Lớp", "Số mẫu", "Precision", "Recall", "F1"],
        [
            [c["label"].title(), c["support"], *[f"{c[k]:.3f}" for k in ("precision", "recall", "f1")]]
            for c in m["per_class"]
        ],
    )
    return (
        "<br>".join(escape(line) for line in lines)
        + "<p><b>Ma trận nhầm lẫn</b></p>"
        + confusion
        + "<p><b>Chỉ số từng lớp</b></p>"
        + scores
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
                f"     ·     {cell('status', r['status'])}",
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


class Analysis(PaginatedPage):
    def __init__(self, app):
        super().__init__(
            app,
            "analysis",
            "Phân tích file",
            "Chọn một file rồi bấm Bắt đầu phân tích. Ứng dụng chỉ đọc dữ liệu trên máy của bạn.",
        )
        self.job_id = None
        self.job = None
        self.keep_history = False
        self.job_offset = self.job_total = 0
        self.job_query = ""
        self.path = None
        self.uploading = False
        self.add_split(self.source_card(), self.create_result_card()).setSizes([440, 560])
        self.add_result_tabs()
        self.set_result_controls(False)
        self.tabs.hide()
        self.finish()

    def source_card(self):
        source = Card("1. Chọn dữ liệu")
        self.drop = DropZone()
        self.drop.dropped.connect(self.set_file)
        source.box.addWidget(self.drop)
        self.pick = button("Chọn file từ máy", self.choose, "folder")
        self.example = button("Dùng file mẫu", self.try_example, "analysis")
        self.example.setVisible(DEMO_CSV.is_file())
        source.box.addLayout(row(self.pick, self.example))
        self.path_label = text("", "muted", True)
        self.path_label.hide()
        self.example.setToolTip("File AWID có nhãn gốc. Phiên mẫu được lưu trong lịch sử.")
        source.box.addWidget(self.path_label)
        self.layout = combo(
            [("CSV AWID 2 · 154 hoặc 155 cột", "awid"), ("CSV đã chuẩn bị · 75 cột đầu vào", "features")]
        )
        source.box.addWidget(self.layout)
        self.layout.hide()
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

    def create_result_card(self):
        result = Card("2. Đọc kết quả")
        self.result_card = result
        result.hide()
        self.phase = text("", "eyebrow")
        self.heading = text("", "section", True)
        self.message = text("", None, True)
        result.box.addWidget(self.phase)
        result.box.addWidget(self.heading)
        result.box.addWidget(self.message)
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
            ],
            empty="Không có dòng phù hợp trong phần đã lưu.",
            page_viewport=self.viewport(),
            visible_rows=20,
        )
        detail_box.addWidget(self.records)
        self.records.table.doubleClicked.connect(lambda: inspect(self, self.records.current()))
        detail_box.addWidget(
            button("Vì sao AI chọn kết quả này?", lambda: inspect(self, self.records.current()), "model")
        )
        self.pager(detail_box, self.page)
        self.tabs.addTab(details, "Chi tiết kết quả")
        self.evaluation = QTextBrowser()
        self.evaluation.setOpenLinks(False)
        self.evaluation.setMinimumHeight(330)
        self.evaluation.setToolTip(
            "Ma trận có hàng là nhãn gốc, cột là dự đoán. Điểm bằng 0 nếu mẫu số bằng 0. "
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
        self.editor = TableEditor(self.jobs, self.delete)
        actions = row(self.editor)
        actions.addStretch()
        self.job_previous, self.job_next = page_buttons(actions, self.job_page)
        history.box.addLayout(actions)
        history.box.addStretch()
        self.tabs.addTab(history, "Các lần phân tích")
        self.info = Details(250)
        info_tab = ContentTab()
        info_tab.box.addWidget(self.info)
        self.tabs.addTab(info_tab, "Thông tin kỹ thuật")

    def set_result_controls(self, complete, labeled=False):
        if not complete:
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
        path = choose_file(self)
        if path:
            self.set_file(path)

    def set_file(self, path):
        if self.uploading or (self.job and self.job["status"] in ("running", "queued")):
            self.app.notify("Hãy chờ lần phân tích hiện tại hoàn tất hoặc bấm Hủy tác vụ.")
            return
        p = Path(path)
        if not p.is_file() or p.suffix.lower() not in (".csv", ".pcap", ".pcapng"):
            self.app.error(ValueError("Chọn một file CSV, PCAP hoặc PCAPNG hợp lệ."))
            return
        self.job = self.job_id = None
        self.set_result_controls(False)
        self.set_records([])
        self.records.search.clear()
        self.info.clear()
        self.evaluation.clear()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.verticalScrollBar().setValue(0)
        demo = p == DEMO_CSV
        self.result_card.hide()
        self.progress.hide()
        self.layout.setCurrentIndex(0)
        self.path = p
        self.path_label.setText(f"{p.name} · {p.stat().st_size / MIB:.2f} MiB")
        self.path_label.show()
        self.path_label.setToolTip(str(p))
        self.layout.setVisible(p.suffix.lower() == ".csv" and not demo)
        self.drop.caption.setText("Đã chọn file mẫu" if demo else "Đã chọn dữ liệu")
        self.drop.setToolTip("Kéo thả file khác để thay thế.")
        self.start_button.setEnabled(True)

    def analyze(self):
        if not self.path or self.uploading:
            return
        if not self.app.ready:
            self.app.notify("Ứng dụng đang khởi động. Hãy bấm lại khi AI sẵn sàng.")
            return
        kind = "csv" if self.path.suffix.lower() == ".csv" else "pcap"
        path = self.path
        params = {"filename": "Mẫu AWID - " + path.name if path == DEMO_CSV else path.name}
        if kind == "csv":
            params["csv_layout"] = self.layout.currentData()
        limit = self.app.limits.get(
            "csv_upload_bytes" if kind == "csv" else "capture_upload_bytes",
            32 * MIB if kind == "csv" else 64 * MIB,
        )
        try:
            size = path.stat().st_size
        except OSError:
            self.app.error(ValueError("Không còn đọc được file đã chọn. Kiểm tra vị trí file rồi chọn lại."))
            return
        if size > limit:
            self.app.error(ValueError(f"File vượt giới hạn {limit / MIB:.0f} MiB. Hãy chọn file nhỏ hơn."))
            return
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
        self.message.setText(path.name)
        self.start_button.setEnabled(False)
        self.phase.setText("ĐANG MỞ FILE")
        self.progress.setRange(0, 0)

        def uploaded(value):
            self.uploading = False
            self.choose_job(value["id"])

        def failed(exc):
            self.heading.setText("Chưa phân tích được file")
            self.progress.hide()
            self.uploading = False
            self.start_button.setEnabled(True)
            self.progress.setRange(0, 100)
            self.progress.setValue(0)
            self.phase.setText("KHÔNG THỂ MỞ FILE")
            self.app.error(exc)

        if not self.app.work(
            "analysis:upload",
            lambda: self.app.api.request(
                "POST", "/api/analyze/" + kind, params=params, upload=path, max_upload=limit
            ),
            uploaded,
            failed,
        ):
            failed(ValueError("Ứng dụng đang bận. Vui lòng thử lại."))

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
        if self.uploading:
            return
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
        self.report_button.setEnabled(view.can_report)
        summary = evaluation_html(job, self.app.colors)
        if summary != self.evaluation_content or self.evaluation.document().isEmpty():
            self.evaluation.setHtml(summary)
            self.evaluation_content = summary
        self.info.set(job)
        busy = job["status"] in ("running", "queued")
        self.cancel_button.setEnabled(busy)
        self.progress.setVisible(busy)
        self.start_button.setEnabled(bool(self.path) and not busy)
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
        if self.job_id:
            self.request(
                "cancel",
                lambda: self.app.api.request("POST", "/api/analysis/jobs/" + self.job_id + "/cancel", {}),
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
        self.start_button.setEnabled(bool(self.path))
        self.refresh()

    def report(self):
        if self.job and present_analysis(self.job).can_report:
            self.app.pages["reports"].select_job(self.job_id)
            self.app.navigate("reports")
