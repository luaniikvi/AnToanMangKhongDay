"""One retained detection, read on demand from the local explanation endpoint."""

from datetime import datetime
from math import isfinite

from PySide6.QtCore import QEvent, QRectF, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QDialog, QGridLayout, QHeaderView, QPlainTextEdit, QScrollArea, QSizePolicy,
    QTabWidget, QVBoxLayout, QWidget,
)
from shiboken6 import isValid

from backend.app.config import MODEL_FEATURE_COUNT
from backend.app.core.frame_view import FIELDS
from file_manager import ID_TO_LABEL

from .design import Bar, DataTable, button, combo, text
from .presentation import PLAIN_LABELS, cell, comparison_label, number, sample_summary
from .qt_base import dialog_footer, row, size_dialog


def observation_time(record):
    """The packet clock and the inference clock can differ by years."""
    times = []
    for key, caption in (("source_timestamp", "Gói tin"), ("timestamp", "Xử lý")):
        raw = record.get(key)
        if raw is None:
            continue
        try:
            try:
                stamp = datetime.fromisoformat(str(raw))
            except ValueError:
                stamp = datetime.fromtimestamp(float(raw)).astimezone()
            times.append(f"{caption} {stamp.astimezone():%d/%m/%Y %H:%M:%S %z}")
        except (ValueError, OverflowError, TypeError, OSError):
            continue
    return "   ·   ".join(times) or "Không có thời điểm ghi nhận"


def stored_scores(record):
    scores = record.get("class_probabilities") or {}
    if not scores and record.get("prediction_score") is not None:
        scores = {record.get("predicted_label"): record["prediction_score"]}
    return [(key, scores[key]) for key in ID_TO_LABEL.values()
            if isinstance(scores.get(key), (float, int)) and isfinite(scores[key]) and 0 <= scores[key] <= 1]


def strongest(xai, key):
    """Keep the model's original positions, including informative missing values."""
    values = xai["classes"][key]["contributions"]
    order = sorted((i for i, value in enumerate(values) if value), key=lambda i: -abs(values[i]))
    return [(xai["features"][i], values[i]) for i in order[:3]]


class Measure(QWidget):
    """Fixed 0–1 scale for class scores, symmetric scale for signed raw margins."""

    def __init__(self, fraction, caption, *, signed=False, highlighted=False):
        super().__init__()
        self.fraction, self.signed, self.highlighted = fraction, signed, highlighted
        self.setAccessibleName(caption)
        self.setToolTip(caption)
        self.setMinimumSize(72, 16)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

    def paintEvent(self, event):
        colors = self.window().colors
        painter = QPainter(self)
        width, y = self.width(), self.height() / 2
        painter.fillRect(QRectF(0, y - 4, width, 8), QColor(colors["line"]))
        zero = width * .5 if self.signed else 0
        end = zero + (width - zero) * self.fraction
        tone = "warn" if self.fraction < 0 else "accent" if self.signed or self.highlighted else "muted"
        painter.fillRect(QRectF(min(zero, end), y - 4, abs(end - zero), 8), QColor(colors[tone]))
        if self.signed:
            painter.fillRect(QRectF(zero, y - 8, 1, 16), QColor(colors["text"]))
        painter.end()


def inspect(page, record, *, owner=None, current=None):
    """A modal, cancellable view. Late results never open another window."""
    if not record or not record.get("id"):
        page.app.notify("Chọn một dòng còn lưu để xem giải thích.")
        return
    key, job_id = record["id"], record.get("job_id")
    source = owner or page
    previous = getattr(source, "_sample_dialog", None)
    if previous and isValid(previous) and previous.isVisible():
        if previous.requested_id == key:
            previous.raise_()
            return previous
        previous.reject()
    dialog = SampleDialog(page, owner=owner)
    source._sample_dialog = dialog
    dialog.requested_id = key
    dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
    dialog.open()

    def active():
        if not isValid(dialog) or not dialog.isVisible():
            return False
        if page.app.page != page.name or (current and (current() or {}).get("id") != key):
            dialog.reject()
            return False
        return True

    def failed(exc):
        if active():
            dialog.verdict.setText("Không thể giải thích mẫu đã chọn.")
            dialog.identity.setText(str(exc))

    def received(data):
        if not active():
            return
        item = data.get("detection") or {}
        if item.get("id") != key or (job_id and item.get("job_id") != job_id):
            failed(ValueError("Mã mẫu hoặc mã phiên trả về không khớp. Hãy chọn lại dòng."))
            return
        dialog.render_sample(data)

    if not page.request(f"inspect:{id(dialog)}", lambda: page.app.api.get(
            f"/api/detections/{key}/explanation"), received, failed):
        failed(ValueError("Dịch vụ đang bận hoặc chưa kết nối. Đóng cửa sổ rồi thử lại."))
    return dialog


class SampleDialog(QDialog):
    def __init__(self, parent, data=None, *, owner=None):
        super().__init__(owner or parent)
        self.page, self.owner = parent, owner
        self.colors = parent.app.colors
        self.requested_id = None
        self.setWindowTitle("Giải thích dự đoán")
        size_dialog(self, 960, 696)
        self.body = QVBoxLayout(self)
        self.body.setContentsMargins(20, 16, 20, 16)
        self.body.setSpacing(8)
        self.verdict = text("Đang đọc mẫu và kiểm tra phiên bản mô hình…", "section", True)
        self.identity = text("", "muted", True)
        self.body.addWidget(self.verdict)
        self.body.addWidget(self.identity)
        self.tabs = QTabWidget()
        self.tabs.setUsesScrollButtons(True)
        self.body.addWidget(self.tabs, 1)
        self.actions = row()
        self.body.addLayout(self.actions)
        self.actions.addStretch()
        self.actions.addWidget(dialog_footer(self, "Quay lại"))
        parent.installEventFilter(self)
        if owner:
            owner.installEventFilter(self)
        if data is not None:
            self.render_sample(data)

    def eventFilter(self, source, event):
        if event.type() == QEvent.Type.Hide and source in (self.owner, self.page) and self.isVisible():
            self.reject()
        return False

    def render_sample(self, data):
        r = self.record = data["detection"]
        self.xai = data.get("explanation")
        key = r.get("predicted_label")
        mode = cell("mode", r.get("mode"))
        self.setWindowTitle(f"Giải thích dự đoán · {mode} · Dòng / khung {r['source_row']}")
        result = f"Dự đoán · {PLAIN_LABELS[key]} ({key.title()})" if key else "Không đủ dữ liệu để phân loại"
        if key and r.get("expected_class_id") is not None:
            result += " · " + comparison_label(r)
        self.verdict.setText(result)
        self.verdict.setToolTip(sample_summary(r))
        quality = {"low_confidence": "Điểm thấp · giữ nguyên nhãn",
                   "insufficient_data": "Không đủ dữ liệu"}.get(r.get("status"), cell("status", r.get("status")))
        self.identity.setText(
            f"{mode} · Phiên {r['job_id'][:8]} · Dòng / khung {number(r['source_row'])} · Mẫu #{r['id']} · {quality}\n"
            f"{observation_time(r)} · {number(r.get('available_features'))}/{MODEL_FEATURE_COUNT} đặc trưng"
        )
        self.identity.setToolTip(f"Phiên {r['job_id']}")
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        overview = QWidget()
        scroll.setWidget(overview)
        intro = QVBoxLayout(overview)
        intro.setContentsMargins(4, 12, 12, 4)
        intro.setSpacing(8)
        self.tabs.addTab(scroll, "Dự đoán")
        self.scores = stored_scores(r)
        if self.scores:
            intro.addWidget(text("Điểm phân loại · thang 0–1", "section", True))
            bars = QGridLayout()
            bars.setHorizontalSpacing(16)
            bars.setVerticalSpacing(4)
            for i, (name, score) in enumerate(self.scores):
                caption = f"{PLAIN_LABELS[name]} ({name.title()})"
                value = f"{score:.6f}" if not 0 < score < 1e-6 else f"{score:.3g}"
                bars.addWidget(text(caption, "good" if name == key and key == "normal" else None), i, 0)
                bars.addWidget(Measure(score, f"{caption} · {value}", highlighted=name == key), i, 1)
                bars.addWidget(text(value), i, 2, Qt.AlignmentFlag.AlignRight)
            bars.setColumnStretch(1, 1)
            intro.addLayout(bars)
            intro.addWidget(text("Điểm chưa hiệu chỉnh, không cho biết xác suất bị xâm nhập.", "muted", True))
        expected = ID_TO_LABEL.get(r.get("expected_class_id"))
        intro.addWidget(text(f"Nhãn gốc · {PLAIN_LABELS[expected]} ({expected.title()})" if expected
                             else "Chưa có nhãn gốc để kiểm chứng", "muted", True))
        self.factors = []
        if self.xai and key in self.xai["classes"]:
            self.factors = strongest(self.xai, key)
            intro.addSpacing(4)
            intro.addWidget(text(f"Đóng góp vào điểm thô của lớp {key.title()} · TreeSHAP", "section", True))
            if self.factors:
                factors = QGridLayout()
                factors.setHorizontalSpacing(16)
                factors.setVerticalSpacing(8)
                peak = abs(self.factors[0][1])
                for i, (feature, value) in enumerate(self.factors):
                    observed = "thiếu giá trị" if feature["value"] is None else f"giá trị {feature['value']:g}"
                    caption = f"{feature['meaning']} · {observed}"
                    direction = "Tăng" if value > 0 else "Giảm"
                    delta = f"{direction} {value:+.5g}"
                    name = text(caption, None, True)
                    name.setToolTip(feature["field"])
                    factors.addWidget(name, i, 0)
                    factors.addWidget(Measure(value / peak, delta, signed=True), i, 1)
                    factors.addWidget(text(delta, "warn" if value < 0 else None), i, 2, Qt.AlignmentFlag.AlignRight)
                factors.setColumnStretch(0, 3)
                factors.setColumnStretch(1, 2)
                intro.addLayout(factors)
            else:
                intro.addWidget(text("Không có đóng góp khác 0 cho lớp được chọn.", "muted", True))
            intro.addWidget(text(
                "Vạch giữa là 0. Điểm thô được tính trước khi quy đổi sang thang 0–1. "
                "TreeSHAP giải thích dự đoán, chưa xác định nguyên nhân sự kiện.",
                "muted", True))
            self.add_technical(key)
            self.to_report = button("Đưa mẫu vào báo cáo", self.report, "reports")
            self.actions.insertWidget(0, self.to_report)
        else:
            intro.addWidget(text(data.get("notice") or "Chưa có dữ liệu giải thích cho mẫu này.", "warn", True))
        intro.addStretch()
        if self.page.name != "analysis":
            self.actions.insertWidget(0, button("Mở phiên", self.open_session, "analysis"))
        self.add_frame(data.get("frame"))
        version = r.get("model_checksum")
        metadata = QPlainTextEdit()
        metadata.setReadOnly(True)
        metadata.setPlainText(
            f"Phiên {r['job_id']}\n\n"
            + (f"SHA-256 mô hình của phiên\n{version}" if version else "Không có thông tin phiên bản")
            + "\n\nSHA-256 lược đồ đầu vào\n" + (r.get("feature_schema_checksum") or "Không có thông tin phiên bản"))
        self.tabs.addTab(metadata, "Phiên bản")

    def leave(self):
        self.accept()
        if self.owner:
            self.owner.accept()

    def report(self):
        self.leave()
        self.page.app.pages["reports"].select_job(self.record["job_id"], detection_id=self.record["id"])
        self.page.app.navigate("reports")

    def open_session(self):
        if self.page.app.pages["analysis"].choose_job(self.record["job_id"]) is False:
            return
        self.leave()
        self.page.app.navigate("analysis")

    def add_frame(self, observed):
        if not observed:
            return
        links = {}
        for feature in (self.xai or {}).get("features", []):
            links.setdefault(feature["tshark"], []).append(feature["name"])
        lines = [f"{observed.get('type', 'Chưa rõ loại')} · — = không có dữ liệu"]
        lines.extend(f"{key}    {observed.get(key, '—')}    {'  '.join(links.get(key, []))}"
                     for key in ("frame.number", *FIELDS, "wlan.ssid.hex"))
        frame = QPlainTextEdit()
        frame.setReadOnly(True)
        frame.setPlainText("\n".join(lines))
        self.tabs.addTab(frame, "Khung 802.11")

    def add_technical(self, key):
        panel = QWidget()
        box = QVBoxLayout(panel)
        self.category = combo([(k.title(), k) for k in ID_TO_LABEL.values() if k in self.xai["classes"]])
        self.category.setCurrentIndex(self.category.findData(key))
        self.top = combo([(f"{n} trường", n) for n in (5, 10, 20)])
        self.top.setAccessibleName("Số trường có đóng góp lớn nhất")
        self.total = text("", "muted", True)
        box.addLayout(row(self.category, self.top, self.total))
        self.chart = DataTable([
            ("name", "Mã"), ("field", "Trường AWID"), ("meaning", "Ý nghĩa"),
            ("value", "Đầu vào"), ("delta", "Đóng góp"), ("bar", "− Điểm thô +"),
        ], height=120)
        self.chart.table.setItemDelegateForColumn(5, Bar(self.chart.table))
        self.chart.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for i, width in enumerate((84, 155, 238, 90, 110, 190)):
            self.chart.table.setColumnWidth(i, width)
        box.addWidget(self.chart)
        box.addWidget(text("Xếp theo độ lớn tuyệt đối. Trường thiếu có thể đóng góp qua nhánh mặc định của cây.", "muted", True))
        self.tabs.addTab(panel, "Điểm thô")
        self.category.currentIndexChanged.connect(self.render_class)
        self.top.currentIndexChanged.connect(self.render_class)
        self.render_class()
        features = self.xai["features"]
        missing = [f for f in features if f["value"] is None]
        self.list_fields(missing, f"Thiếu ({len(missing)})")
        self.list_fields(features, f"{len(features)} đầu vào")

    def list_fields(self, items, title):
        table = DataTable([
            ("name", "Mã"), ("field", "AWID"), ("tshark", "TShark"),
            ("meaning", "Ý nghĩa"), ("value", "Giá trị"),
        ], empty="Không có trường thiếu.", height=120)
        table.set(items)
        self.tabs.addTab(table, title)

    def render_class(self):
        selected = self.xai["classes"][self.category.currentData()]
        delta = selected["contributions"]
        order = sorted(range(len(delta)), key=lambda i: -abs(delta[i]))[: self.top.currentData()]
        peak = max(map(abs, delta)) or 1
        self.chart.set([dict(self.xai["features"][i], delta=f"{delta[i]:+.6f}", bar=delta[i] / peak) for i in order])
        self.total.setText(f"Nền {selected['base']:.6f} + tổng {len(delta)} đóng góp ({sum(delta):+.6f})"
                           f" = điểm thô {selected['raw']:.6f}")
