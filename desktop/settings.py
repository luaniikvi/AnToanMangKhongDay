"""Biểu mẫu desktop và tham số dịch vụ có phạm vi lưu riêng."""

from PySide6.QtWidgets import QDoubleSpinBox, QSpinBox
from backend.app.config import MIB
from .design import Card, button, combo, field, text
from .net_settings import DetectorSettings
from .qt_base import Page, row, select_value, technical


class Settings(Page):
    def __init__(self, app):
        super().__init__(app, "settings", "Cài đặt", "Giao diện trên máy này và tham số của các phiên mới.")
        self.saved_values = None
        self.tools = {}
        appearance = Card("Giao diện")
        self.theme = combo([("Tối", "dark"), ("Sáng", "light")])
        select_value(self.theme, app.theme_name)
        self.font = QSpinBox()
        self.font.setRange(12, 16)
        self.font.setSuffix(" px")
        self.font.setValue(app.font_size)
        appearance.box.addWidget(text("Xem trước trên toàn bộ cửa sổ. Chọn Lưu giao diện để dùng lại khi khởi động.", "muted", True))
        field(appearance.box, "Chủ đề", self.theme)
        field(appearance.box, "Cỡ chữ", self.font)
        appearance.box.addStretch()
        appearance.box.addWidget(button("Xem trước", self.preview, "sun"))
        appearance.box.addLayout(row(button("Hủy thay đổi", self.undo_appearance),
                                      button("Lưu giao diện", self.appearance, "check", "primary")))
        self.inference = inference = Card("Xử lý AI")
        self.threshold = QDoubleSpinBox()
        self.threshold.setRange(0, 1)
        self.threshold.setDecimals(6)
        self.threshold.setSingleStep(.05)
        self.batch = QSpinBox()
        self.batch.setRange(32, 512)
        self.page_size = QSpinBox()
        self.page_size.setRange(1, 200)
        field(inference.box, "Ngưỡng đánh dấu điểm thấp", self.threshold)
        inference.box.addWidget(text("Điểm dưới ngưỡng được đánh dấu để kiểm tra thêm. Nhãn dự đoán giữ nguyên.", "muted", True))
        controls = row()
        field(controls, "Mẫu mỗi lô", self.batch)
        field(controls, "Dòng mỗi trang", self.page_size)
        inference.box.addLayout(controls)
        inference.box.addWidget(text("Một lô gồm 32–512 mẫu xử lý cùng lúc. Mỗi lần tải bảng lấy 1–200 dòng. Thay đổi không phân loại lại lịch sử.", "muted", True))
        self.save_button = button("Lưu xử lý AI", self.save, "check", "primary")
        inference.box.addLayout(row(button("Hủy thay đổi", self.undo), self.save_button))
        inference.setEnabled(False)
        self.add_split(appearance, inference)
        self.availability = text("Đang đọc cấu hình dịch vụ…", "muted", True)
        self.box.addWidget(self.availability)
        self.network_settings = DetectorSettings(self)
        self.box.addWidget(self.network_settings)
        resources = Card("Tài nguyên và lưu trữ")
        self.resource_text = text("Đang đọc dung lượng…", wrap=True)
        resources.box.addWidget(self.resource_text)
        self.info = technical(resources.box, "Hạn mức chỉ đọc", 240)
        self.box.addWidget(resources)
        diagnostics = Card("Chẩn đoán hệ thống")
        self.diagnostics = text("Đang kiểm tra dịch vụ…", wrap=True)
        diagnostics.box.addWidget(self.diagnostics)
        diagnostics.box.addWidget(button("Đọc lại trạng thái", self.recheck, "refresh"))
        self.box.addWidget(diagnostics)
        self.finish()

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

    def preview(self):
        self.app.font_size = self.font.value()
        self.app.apply_theme(self.theme.currentData())

    def undo_appearance(self):
        theme, self.app.font_size = self.app.saved_appearance
        self.app.apply_theme(theme)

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
        self.network_settings.save_button.setEnabled(not busy and self.network_settings.data is not None)
        self.save_button.setEnabled(self.loaded and not busy)
        self.availability.setText("Mất kết nối. Đang hiển thị dữ liệu cũ." if self.app.disconnected else
                                  "Chờ tác vụ kết thúc trước khi lưu cấu hình xử lý hoặc quy tắc." if busy else
                                  "Cấu hình xử lý và quy tắc áp dụng cho phiên mới." if self.loaded else "Đang đọc cấu hình…")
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
        def usage(title, source, key, limit):
            return f"{title}   {mib(source.get(key))} / {mib(limits.get(limit))} MiB"
        self.resource_text.setText("\n".join([
            usage("SQLite gồm WAL và SHM", database, "bytes", "database_bytes_including_wal_shm"),
            usage("Tệp capture", storage, "capture_bytes", "capture_bytes"),
            usage("CSV tạm", storage, "csv_upload_bytes", "csv_storage_bytes"),
            usage("Báo cáo", storage, "report_bytes", "report_bytes"),
            f"Mỗi tệp CSV tối đa {mib(limits.get('csv_upload_bytes'))} MiB · Capture {mib(limits.get('capture_upload_bytes'))} MiB",
        ]))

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
            self.app.notify("Đã lưu cấu hình xử lý.")
        if not self.request("save", lambda: self.app.api.request("PUT", "/api/settings", body), saved, failed):
            failed(RuntimeError("Chưa thể lưu. Các thay đổi vẫn được giữ."))
