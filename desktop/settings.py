"""Biểu mẫu desktop và tham số dịch vụ có phạm vi lưu riêng."""

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QDoubleSpinBox, QGridLayout, QSpinBox, QTabWidget, QWidget
from backend.app.config import MIB
from .design import Card, ContentTab, button, combo, field, text
from .net_settings import DetectorSettings
from .qt_base import Page, row, select_value, technical


class ScoreInput(QDoubleSpinBox):
    """Keep the six editable decimal places without padding a short score with zeros."""

    def textFromValue(self, value):
        formatted = super().textFromValue(value)
        separator = self.locale().decimalPoint()
        if separator in formatted:
            return formatted.rstrip("0").removesuffix(separator)
        return formatted


class Settings(Page):
    def __init__(self, app):
        super().__init__(app, "settings", "Cài đặt", "Giao diện trên máy này và tham số của các phiên mới.")
        self.saved_values = None
        self.tools = {}
        self.tabs = QTabWidget()
        self.tabs.setUsesScrollButtons(True)
        self.box.addWidget(self.tabs)
        general, network, system = ContentTab(), ContentTab(), ContentTab()
        self.tabs.addTab(general, "Giao diện và xử lý AI")
        self.tabs.addTab(network, "Quy tắc mạng")
        self.tabs.addTab(system, "Tài nguyên và chẩn đoán")
        appearance = Card("Giao diện")
        self.theme = combo([("Tối", "dark"), ("Sáng", "light")])
        select_value(self.theme, app.theme_name)
        self.font = QSpinBox()
        self.font.setRange(12, 16)
        self.font.setSuffix(" px")
        self.font.setValue(app.font_size)
        controls = row()
        field(controls, "Chủ đề", self.theme)
        field(controls, "Cỡ chữ", self.font)
        appearance.box.addLayout(controls)
        self.appearance_undo = button("Hủy thay đổi", self.undo_appearance, variant="ghost")
        self.appearance_save = button("Lưu giao diện", self.appearance, "check", "primary")
        self.appearance_preview = button("Xem trước", self.preview, "sun")
        actions = row(text("Lưu trên máy này để dùng khi mở lại.", "muted", True))
        actions.setStretch(0, 1)
        for widget in (self.appearance_preview, self.appearance_undo, self.appearance_save):
            actions.addWidget(widget)
        appearance.box.addLayout(actions)
        self.theme.currentIndexChanged.connect(self.appearance_changed)
        self.font.valueChanged.connect(self.appearance_changed)
        self.appearance_changed()

        self.inference = inference = Card("Xử lý AI")
        self.threshold = ScoreInput()
        self.threshold.setRange(0, 1)
        self.threshold.setDecimals(6)
        self.threshold.setSingleStep(.05)
        self.batch = QSpinBox()
        self.batch.setRange(32, 512)
        self.batch.setSuffix(" mẫu")
        self.page_size = QSpinBox()
        self.page_size.setRange(1, 200)
        self.page_size.setSuffix(" dòng")
        self.batch.setToolTip("Số mẫu xử lý cùng lúc trong một lô.")
        self.page_size.setToolTip("Số dòng lấy về mỗi lần tải một trang của bảng.")
        inference_controls = QGridLayout()
        inference_controls.setHorizontalSpacing(16)
        inference_controls.setVerticalSpacing(8)
        field(inference_controls, "Ngưỡng điểm thấp", self.threshold)
        field(inference_controls, "Mẫu mỗi lô", self.batch)
        inference.box.addLayout(inference_controls)
        inference.box.addWidget(text("Áp dụng cho phiên mới. Lịch sử giữ nguyên.", "muted", True))
        self.save_button = button("Lưu xử lý AI", self.save, "check", "primary")
        self.undo_button = button("Hủy thay đổi", self.undo, variant="ghost")
        self.availability = text("Đang đọc cấu hình dịch vụ…", "muted", True)
        actions = row(self.availability, self.undo_button, self.save_button)
        actions.setStretch(0, 1)
        inference.box.addLayout(actions)
        inference.setEnabled(False)

        display_controls = QGridLayout()
        display_controls.setHorizontalSpacing(16)
        display_controls.setVerticalSpacing(8)
        field(display_controls, "Dòng mỗi trang", self.page_size)
        appearance.box.addLayout(display_controls)

        # Two columns at desktop width: display settings left, inference right.
        self.general_grid = QWidget()
        grid = QGridLayout(self.general_grid)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(16)
        grid.setVerticalSpacing(12)
        grid.addWidget(appearance, 0, 0)
        grid.addWidget(inference, 0, 1)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)
        general.box.addWidget(self.general_grid)
        self.general_cards = (appearance, inference)
        self.general_columns = None
        self.arrange_general(2)
        for control in (self.threshold, self.batch, self.page_size):
            control.valueChanged.connect(self.inference_changed)
        self.inference_changed()
        self.network_settings = DetectorSettings(self)
        self.network_settings.setAccessibleName("Quy tắc phát hiện mạng")
        network.box.addWidget(self.network_settings)
        resources = Card("Tài nguyên và lưu trữ")
        self.resource_text = text("Đang đọc dung lượng…")
        self.resource_usage, self.resource_limit = text(), text()
        usage = QGridLayout()
        usage.setHorizontalSpacing(24)
        usage.setVerticalSpacing(8)
        for i, (title, values) in enumerate((
            ("Loại dữ liệu", self.resource_text),
            ("Đang dùng (MiB)", self.resource_usage),
            ("Hạn mức (MiB)", self.resource_limit),
        )):
            header = text(title, "muted")
            if i:
                header.setAlignment(Qt.AlignmentFlag.AlignRight)
                values.setAlignment(Qt.AlignmentFlag.AlignRight)
            usage.addWidget(header, 0, i)
            usage.addWidget(values, 1, i)
        usage.setColumnStretch(0, 1)
        resources.box.addLayout(usage)
        self.file_limits = text("", "muted", True)
        resources.box.addWidget(self.file_limits)
        self.info = technical(resources.box, "Hạn mức chỉ đọc", 240)
        system.box.addWidget(resources)
        diagnostics = Card("Chẩn đoán hệ thống")
        self.diagnostics = text("Đang kiểm tra dịch vụ…", wrap=True)
        diagnostics.box.addWidget(self.diagnostics)
        actions = row(button("Đọc lại trạng thái", self.recheck, "refresh"))
        actions.addStretch()
        diagnostics.box.addLayout(actions)
        system.box.addWidget(diagnostics)
        self.finish()

    def arrange_general(self, columns):
        if self.general_columns == columns:
            return
        self.general_columns = columns
        grid = self.general_grid.layout()
        for card in self.general_cards:
            grid.removeWidget(card)
        for index, card in enumerate(self.general_cards):
            grid.addWidget(card, index // columns, index % columns)
        for column in range(2):
            grid.setColumnStretch(column, 1 if column < columns else 0)
        for row in range(2):
            grid.setRowStretch(row, 0)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "general_grid"):
            self.arrange_general(2 if self.viewport().width() >= 900 else 1)

    def refresh(self):
        self.network_settings.load()
        if not self.loaded:
            self.request("refresh", lambda: self.app.api.get("/api/settings"))
        self.update_health()

    def recheck(self):
        self.app.check_health()
        def update(data):
            self.tools = data.get("tools_found", {})
            self.update_health()
        self.request("diagnose", lambda: self.app.api.get("/api/settings"), update)

    def received(self, value):
        self.saved_values = value["settings"]
        self.tools = value.get("tools_found", {})
        self.undo()
        self.app.page_size = self.saved_values["page_size"]
        self.app.limits = value["read_only_limits"]
        self.info.set(self.app.limits)
        self.loaded = True
        self.inference.setEnabled(True)
        self.update_health()

    def undo(self):
        if self.saved_values:
            self.threshold.setValue(self.saved_values["confidence_threshold"])
            self.batch.setValue(self.saved_values["batch_size"])
            self.page_size.setValue(self.saved_values["page_size"])

    def inference_changed(self):
        settings = self.saved_values
        changed = settings is not None and (
            self.threshold.value() != round(settings["confidence_threshold"], self.threshold.decimals())
            or self.batch.value() != settings["batch_size"]
            or self.page_size.value() != settings["page_size"]
        )
        self.save_button.setVisible(changed)
        self.undo_button.setVisible(changed)

    def appearance_changed(self):
        selected = self.theme.currentData(), self.font.value()
        current = self.app.theme_name, self.app.font_size
        self.appearance_preview.setEnabled(selected != current)
        self.appearance_undo.setVisible(current != self.app.saved_appearance or selected != self.app.saved_appearance)
        self.appearance_save.setVisible(selected != self.app.saved_appearance)

    def preview(self):
        self.app.font_size = self.font.value()
        self.app.apply_theme(self.theme.currentData())
        self.appearance_changed()

    def undo_appearance(self):
        theme, self.app.font_size = self.app.saved_appearance
        self.app.apply_theme(theme)
        self.appearance_changed()

    def appearance(self):
        self.preview()
        if self.app.save_appearance():
            self.app.notify("Đã lưu giao diện cho máy này.")

    def busy_jobs(self):
        jobs = (self.app.health or {}).get("jobs", {})
        return bool(jobs.get("admitted_uploads_and_jobs") or jobs.get("stream_active") or self.app.disconnected)

    def update_health(self):
        health = self.app.health or {}
        busy = self.busy_jobs()
        self.appearance_changed()
        self.network_settings.update_actions()
        self.save_button.setEnabled(self.loaded and not busy)
        self.availability.setText("Mất kết nối. Đang hiển thị dữ liệu cũ." if self.app.disconnected else
                                  "Chờ tác vụ kết thúc rồi lưu cấu hình." if busy else
                                  "Phiên mới dùng ngưỡng và cỡ lô đã lưu. Lịch sử giữ nguyên." if self.loaded else "Đang đọc cấu hình…")
        def tool(label, key):
            state = {True: "đã tìm thấy", False: "không tìm thấy"}.get(self.tools.get(key), "chưa kiểm tra")
            return f"{label} {state}"
        state = {"ok": "đã kết nối", "degraded": "cần kiểm tra"}.get(health.get("status"), "chưa xác định")
        wifi = {True: "đã nạp", False: "chưa nạp"}.get(health.get("model_loaded"), "chưa xác định")
        if self.app.disconnected:
            state, wifi = "mất kết nối", "chưa thể kiểm tra lại"
        self.diagnostics.setText(
            f"Dịch vụ {state} · AI Wi-Fi {wifi}\n{tool('TShark', 'tshark')} · {tool('Dumpcap', 'dumpcap')}\n"
            "Tìm thấy công cụ chưa xác nhận quyền thu hay khả năng của thiết bị.")
        limits = self.app.limits
        if not limits:
            return
        database, storage = health.get("database") or {}, health.get("storage") or {}
        def mib(value):
            return "—" if value is None else f"{value/MIB:.2f}".replace(".", ",")
        rows = (
            ("SQLite gồm WAL và SHM", database.get("bytes"), "database_bytes_including_wal_shm"),
            ("Bản ghi mạng", storage.get("capture_bytes"), "capture_bytes"),
            ("CSV tạm", storage.get("csv_upload_bytes"), "csv_storage_bytes"),
            ("Báo cáo", storage.get("report_bytes"), "report_bytes"),
        )
        self.resource_text.setText("\n".join(title for title, _, _ in rows))
        self.resource_usage.setText("\n".join(mib(value) for _, value, _ in rows))
        self.resource_limit.setText("\n".join(mib(limits.get(key)) for _, _, key in rows))
        self.file_limits.setText(f"Mỗi tệp CSV tối đa {mib(limits.get('csv_upload_bytes'))} MiB"
                                 f" · Mỗi bản ghi mạng tối đa {mib(limits.get('capture_upload_bytes'))} MiB")

    def save(self):
        if not self.loaded or self.busy_jobs():
            self.app.notify("Chờ dịch vụ sẵn sàng và tác vụ kết thúc rồi lưu lại.", True)
            return
        body = dict(confidence_threshold=self.threshold.value(), batch_size=self.batch.value(),
                    page_size=self.page_size.value(), theme=self.saved_values["theme"])
        self.inference.setEnabled(False)
        def failed(exc):
            self.inference.setEnabled(True)
            self.app.error(exc)
        def saved(value):
            self.inference.setEnabled(True)
            self.saved_values = value["settings"]
            self.app.page_size = self.saved_values["page_size"]
            self.inference_changed()
            self.app.notify("Đã lưu cấu hình xử lý.")
        if not self.request("save", lambda: self.app.api.request("PUT", "/api/settings", body), saved, failed):
            failed(RuntimeError("Chưa thể lưu. Các thay đổi vẫn được giữ."))
