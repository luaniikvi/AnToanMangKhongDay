"""Thông tin mô hình và số liệu đã lưu, không khởi động đánh giá hay huấn luyện."""

import json
import math
from pathlib import Path

from PySide6.QtCore import QPoint, QTimer, Qt
from PySide6.QtWidgets import (
    QDialog, QGridLayout, QLabel, QLineEdit, QScrollArea, QSizePolicy, QTabWidget, QVBoxLayout, QWidget,
)
from backend.app.config import PROJECT_ROOT
from file_manager import ID_TO_LABEL

from .design import Card, ContentTab, DataTable, FittedImage, button, text
from .presentation import CLASSES, PLAIN_LABELS, number
from .qt_base import Page, dialog_footer, disclosure, row, size_dialog, technical


def read_benchmark(info, root=PROJECT_ROOT, *, cached_split=False):
    """Chỉ nhận báo cáo hữu hạn có đúng hai hash và đúng thứ tự lớp."""
    work = Path(root) / "work"
    candidates = [work / "evaluation.json"]
    if not cached_split:
        candidates += sorted((work / "awid-test-search").glob("*/evaluation.json"), reverse=True)[:5]
    checksums = info.get("checksums") or {}
    if not all(checksums.get(key) for key in ("wifi_ids_lgbm.pkl", "model_features.pkl")):
        return None
    labels = list(ID_TO_LABEL.values())
    for path in candidates:
        try:
            if not path.is_file() or not path.resolve().is_relative_to(work.resolve()) or path.is_symlink():
                continue
            with path.open("rb") as stream:
                raw = stream.read(131073)
            if len(raw) > 131072:
                continue
            data = json.loads(raw)
            if not isinstance(data, dict):
                continue
            if cached_split:
                if (data.get("split") != "cached_test_split_never_fitted" or data.get("model_checksums") != checksums
                        or data.get("class_order") != labels or data.get("finite") is not True
                        or type(data.get("split_rows")) is not int or type(data.get("sample_rows")) is not int
                        or data["sample_rows"] > data["split_rows"] or data["sample_rows"] != data.get("evaluated_rows")):
                    continue
                m = data
            else:
                if (data.get("artifact_sha256_after") != checksums or data.get("scope") != "awid-test"
                        or data.get("status") != "evaluated"):
                    continue
                m = data["metrics"]
            if not isinstance(m, dict) or m.get("class_order", labels) != labels:
                continue
            rows = m["per_class"]
            if [r["label"] for r in rows] != labels or not all(type(r["support"]) is int and r["support"] >= 0 for r in rows):
                continue
            n = m["evaluated_rows"]
            if type(n) is not int or n <= 0 or n != sum(r["support"] for r in rows):
                continue
            excluded = m.get("excluded_insufficient_rows")
            if excluded is not None and (type(excluded) is not int or excluded < 0):
                continue
            scores = [m["accuracy"], m["macro_f1"]] + [r[k] for r in rows for k in ("precision", "recall", "f1")]
            if not all(type(v) in (int, float) and math.isfinite(v) and 0 <= v <= 1 for v in scores):
                continue
            matrix = m.get("confusion_matrix_true_rows_predicted_columns")
            if matrix is not None and (len(matrix) != 4 or any(
                len(line) != 4 or not all(type(v) is int and v >= 0 for v in line) or sum(line) != row["support"]
                for line, row in zip(matrix, rows)
            )):
                continue
            return m, data.get("evaluated_at") or m.get("evaluated_at")
        except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
            continue
    return None


class EvaluationCard(Card):
    def __init__(self, name, *, cached_split=False):
        super().__init__(name)
        self.cached_split = cached_split
        self.status = text("Đang tìm báo cáo có cùng SHA-256…", "muted", True)
        self.box.addWidget(self.status)
        self.scores = DataTable([("label", "Lớp"), ("support", "Số mẫu"), ("precision", "Precision"),
                                 ("recall", "Recall"), ("f1", "F1")], height=245)
        self.matrix = DataTable([("label", "Thật ↓ / Dự đoán →"), *CLASSES.items()], height=245)
        for grid in (self.scores, self.matrix):
            grid.search.hide()
            grid.hide()
            self.box.addWidget(grid)

    def display(self, report):
        self.scores.hide()
        self.matrix.hide()
        if not report:
            self.status.setText("Chưa có báo cáo hợp lệ khớp với cả hai tệp mô hình.")
            return
        metrics, stamp = report
        count = number(metrics["evaluated_rows"])
        if self.cached_split:
            scope = f"{count} mẫu đã đánh giá trên {number(metrics['split_rows'])} mẫu của tập giữ lại"
        else:
            scope = f"{count} mẫu · Loại do thiếu dữ liệu {number(metrics.get('excluded_insufficient_rows'))}"
        self.status.setText(f"LightGBM · {scope} · {stamp or 'Chưa rõ thời điểm'}\n"
                            f"Accuracy {metrics['accuracy']:.2%} · Macro-F1 {metrics['macro_f1']:.2%}")
        self.scores.set(metrics["per_class"])
        self.scores.show()
        matrix = metrics.get("confusion_matrix_true_rows_predicted_columns")
        if matrix:
            self.matrix.set([dict(zip(CLASSES, line), label=key) for key, line in zip(CLASSES, matrix)])
            self.matrix.show()


class Model(Page):
    def __init__(self, app):
        super().__init__(app, "model", "Mô hình AI", "Nguồn số liệu, phạm vi đánh giá và ánh xạ đầu vào.")
        self.tabs = QTabWidget()
        self.tabs.setUsesScrollButtons(True)
        self.tabs.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.box.addWidget(self.tabs)
        self.box.setStretchFactor(self.tabs, 1)
        summary, evaluation, schema = ContentTab(), ContentTab(), ContentTab()
        self.tabs.addTab(summary, "Mô hình đang dùng")
        self.tabs.addTab(evaluation, "Đánh giá theo bộ dữ liệu")
        self.tabs.addTab(schema, "Đặc trưng và kỹ thuật")
        wifi = Card()
        self.status = text("Đang đọc trạng thái AI Wi-Fi…", "muted", True)
        title = row(text("LightGBM Wi-Fi · AWID 2", "section"))
        self.status.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        title.addWidget(self.status, 1)
        wifi.box.addLayout(title)
        self.inputs = text("", wrap=True)
        wifi.box.addWidget(self.inputs)
        self.categories = QWidget()
        self.class_grid = QGridLayout(self.categories)
        self.class_grid.setContentsMargins(0, 4, 0, 4)
        self.class_grid.setHorizontalSpacing(32)
        self.class_grid.setVerticalSpacing(8)
        self.class_grid.setColumnStretch(3, 1)
        wifi.box.addWidget(self.categories)
        self.categories.hide()
        wifi.box.addWidget(text("Điểm phân loại chưa hiệu chỉnh. TreeSHAP giải thích điểm thô của từng mẫu, không xác nhận sự cố.", "muted", True))
        process = text("Dữ liệu tương thích → Trích xuất và chuẩn hóa → LightGBM → Dự đoán → Giải thích\n"
                       "Mỗi mẫu có thể chỉ quan sát được một phần số trường đầu vào.", "muted", True)
        wifi.box.addWidget(disclosure("Cách mô hình phân loại", process))
        wifi.box.addWidget(process)
        network = Card("Mô hình mạng · luồng TCP/IP")
        self.network_state = text("Đang đọc trạng thái…", wrap=True)
        network.box.addWidget(self.network_state)
        self.network_meta = technical(network.box, "Đặc trưng và thông số AI mạng", 250)
        self.status_row = QWidget()
        self.status_grid = QGridLayout(self.status_row)
        self.status_grid.setContentsMargins(0, 0, 0, 0)
        self.status_grid.setSpacing(12)
        self.status_cards = (wifi, network)
        self.arrange_status(1)
        summary.box.addWidget(self.status_row)
        training = Card("Huấn luyện · số liệu lịch sử")
        self.training = text("Đang đọc metadata…", wrap=True)
        training.box.addWidget(self.training)
        figures = QTabWidget()
        training.box.addWidget(figures)
        for name, title in (("confusion_matrix.png", "Ma trận nhầm lẫn"), ("feature_importance.png", "Độ quan trọng toàn mô hình")):
            pane = ContentTab()
            path = PROJECT_ROOT / "saved_models" / name
            image = FittedImage(path if not path.is_symlink() else "")
            pane.box.addWidget(image)
            if not image.original.isNull():
                pane.box.addWidget(button("Mở ảnh ở kích thước gốc", lambda img=image, label=title: self.enlarge(img, label), "expand"))
            figures.addTab(pane, title)
        training.box.addWidget(text("Ảnh lưu khi huấn luyện. Độ quan trọng toàn mô hình khác với đóng góp TreeSHAP cho một dự đoán.", "muted", True))
        sources = Card("Nguồn đánh giá")
        self.eval_sources = text("Đang đọc nguồn đánh giá…", "muted", True)
        self.eval_sources.setTextFormat(Qt.TextFormat.PlainText)
        sources.box.addWidget(self.eval_sources)
        evaluation.box.addWidget(sources)
        evaluation.box.addWidget(training)
        self.awid = EvaluationCard("AWID Test · bản sao dùng để đánh giá")
        self.holdout = EvaluationCard("AWID 2 · tập kiểm thử tách khi tiền xử lý", cached_split=True)
        evaluation.box.addWidget(self.awid)
        evaluation.box.addWidget(self.holdout)
        measures = text(
            "Precision đo tỷ lệ đúng trong các mẫu dự đoán cùng lớp. Recall đo tỷ lệ tìm đúng trong các mẫu thực của lớp. "
            "Macro-F1 là trung bình F1 của bốn lớp. Ma trận có hàng là nhãn thật, cột là dự đoán. "
            "Mã băm khớp chưa chứng minh dữ liệu độc lập với tập huấn luyện.", "muted", True)
        evaluation.box.addWidget(disclosure("Cách đọc các chỉ số và ma trận", measures))
        evaluation.box.addWidget(measures)
        other = Card("Tệp có nhãn và đánh giá độc lập")
        other.box.addWidget(text("Để đối chiếu tệp có nhãn, chọn phiên rồi mở Sai số AI. Chờ dữ liệu độc lập. Không suy rộng số đo AWID sang mạng thực tế.", "muted", True))
        other.box.addWidget(button("Chọn phiên đã phân tích", lambda: app.pages["history"].sessions(True), "history"))
        evaluation.box.addWidget(other)
        features = Card("Ánh xạ AWID 2 đã đối chiếu")
        self.query = QLineEdit()
        self.query.setPlaceholderText("Tìm theo cột mô hình, chỉ số AWID, tên trường hoặc TShark")
        self.query.setAccessibleName("Tìm đặc trưng")
        self.query.setClearButtonEnabled(True)
        features.box.addWidget(self.query)
        self.count = text("Đang đọc ánh xạ…", "muted", True)
        features.box.addWidget(self.count)
        self.table = DataTable([("feature", "Cột mô hình"), ("awid_index", "AWID (từ 0)"),
                                ("awid_field", "Tên trường AWID"), ("tshark_field", "Trường TShark")],
                               empty="Không có đặc trưng phù hợp.", height=180)
        self.table.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.table.search.hide()
        features.box.addWidget(self.table, 1)
        self.features = []
        self.query.textChanged.connect(self.filter)
        self.detail = technical(features.box, "Metadata và SHA-256", 300)
        schema.box.addWidget(features, 1)
        self.finish()
        self.feature_card = features
        self.tabs.currentChanged.connect(self.fit_features)
        self.mapping_loaded = False

    def arrange_status(self, columns):
        for card in self.status_cards:
            self.status_grid.removeWidget(card)
        for index, card in enumerate(self.status_cards):
            self.status_grid.addWidget(card, index // columns, index % columns)
        for column in range(2):
            self.status_grid.setColumnStretch(column, 1 if column < columns else 0)

    def fit_features(self, *_):
        # Size the table to the room that is actually left below it; a layout
        # stretch alone left the table short while the page still had space.
        if self.tabs.currentIndex() != 2 or not self.table.isVisible():
            return
        top = self.table.mapTo(self.viewport(), QPoint(0, 0)).y()
        if top <= 0:
            return
        # Leave room for the collapsed metadata row, its spacing and the page margin.
        reserved = self.detail.parentWidget().sizeHint().height() + 48
        available = self.viewport().height() - top - reserved
        self.table.setMinimumHeight(max(160, available))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "status_grid"):
            self.arrange_status(2 if self.viewport().width() >= 980 else 1)
        if hasattr(self, "table"):
            QTimer.singleShot(0, self.fit_features)

    def enlarge(self, image, title):
        dialog = QDialog(self)
        dialog.setWindowTitle(title + " · Huấn luyện")
        layout = QVBoxLayout(dialog)
        view = QScrollArea()
        label = QLabel()
        label.setPixmap(image.original)
        label.resize(image.original.size())
        view.setWidget(label)
        layout.addWidget(view)
        layout.addWidget(dialog_footer(dialog))
        size_dialog(dialog, image.original.width() + 60, image.original.height() + 120)
        dialog.exec()
        dialog.deleteLater()

    def model_status(self, data):
        self.network_state.setText(" · ".join(str(v) for v in (
            data.get("algorithm"), data.get("dataset"), data.get("version"), data.get("message") or data.get("status")) if v))
        self.network_meta.set(data)

    def refresh(self):
        api = self.app.api
        self.request("network", lambda: api.get("/api/network/model"), self.model_status,
                     lambda err: self.network_state.setText(f"Chưa đọc được AI mạng. {err}"))
        if not self.mapping_loaded:
            self.request("mapping", lambda: api.get("/api/model/insights"), self.mapping,
                         lambda err: self.count.setText(f"Chưa đọc được ánh xạ. {err}"))
        if not self.loaded:
            def read():
                info = api.get("/api/model/info")
                return info, read_benchmark(info), read_benchmark(info, cached_split=True)
            self.request("refresh", read, self.received, self.info_failed)

    def info_failed(self, err):
        self.status.setText(f"Chưa xác nhận mô hình Wi-Fi đã nạp. {err}")
        self.eval_sources.setText("Chưa đọc được thông tin mô hình. Không có nguồn đánh giá nào được xác nhận.")
        self.training.setText("Chưa đọc được metadata. Vẫn có thể mở ảnh đã lưu.")
        for section in (self.awid, self.holdout):
            section.status.setText("Chưa có thông tin mô hình để kiểm tra nguồn báo cáo.")

    def mapping(self, data):
        self.features = [(r, " ".join(str(r.get(k, "")) for k in ("feature", "awid_index", "awid_field", "tshark_field")).casefold())
                         for r in data["features"]]
        self.mapping_loaded = True
        self.filter()

    def filter(self):
        term = self.query.text().strip().casefold()
        rows = [r for r, searchable in self.features if term in searchable]
        self.count.setText(f"{len(rows)} / {len(self.features)} trường · Chỉ số AWID bắt đầu từ 0")
        self.table.set(rows)

    def received(self, result):
        info, benchmark, holdout = result
        self.loaded = info.get("status") == "loaded"
        checksum = (info.get("checksums") or {}).get("wifi_ids_lgbm.pkl")
        version = f"SHA-256 {checksum[:12]}…" if checksum else "Không có thông tin phiên bản"
        state = "Đã nạp" if self.loaded else "Chưa nạp"
        self.status.setText(f"{state} · {version}")
        self.status.setToolTip(info.get("algorithm") or "")
        classes = info.get("classes") or []
        self.inputs.setText(f"{number((info.get('schema') or {}).get('count'))} trường đầu vào  ·  {len(classes) or '—'} lớp  ·  "
                            f"{number(info.get('runtime_cpu_threads'))} luồng CPU")
        while self.class_grid.count():
            self.class_grid.takeAt(0).widget().deleteLater()
        self.categories.setVisible(bool(classes))
        if classes:
            for column, title in enumerate(("Mã lớp", "Nhóm dự đoán", "Nhãn kỹ thuật")):
                self.class_grid.addWidget(text(title, "muted"), 0, column)
            for index, entry in enumerate(classes, 1):
                label = entry["label"]
                self.class_grid.addWidget(text(entry["class_id"], "muted"), index, 0)
                self.class_grid.addWidget(text(PLAIN_LABELS.get(label, "—")), index, 1)
                self.class_grid.addWidget(text(label.title()), index, 2)
        self.detail.set(info)
        recorded = info.get("recorded_training_metadata") or {}
        def score(key):
            value = recorded.get(key)
            return f"{value:.2%}" if isinstance(value, (float, int)) else "—"
        self.training.setText(f"LightGBM · AWID 2 · {recorded.get('updated_at') or 'Chưa rõ thời điểm'}\n"
                              f"Accuracy {score('last_accuracy')} · Macro-F1 {score('last_macro_f1')} · Metadata không ghi số mẫu đánh giá.")
        self.awid.display(benchmark)
        self.holdout.display(holdout)
        self.eval_sources.setText("\n".join((
            "Huấn luyện · số liệu lịch sử trong metadata, không phải kiểm chứng độc lập.",
            "AWID Test · " + ("có báo cáo khớp SHA-256 của cả hai tệp." if benchmark else "chưa có báo cáo hợp lệ."),
            "AWID 2 giữ lại · " + ("có báo cáo khớp SHA-256 của cả hai tệp." if holdout else "chưa có báo cáo hợp lệ."),
            "Dữ liệu độc lập · Chờ dữ liệu độc lập.",
        )))
