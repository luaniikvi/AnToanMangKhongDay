"""Desktop report selection, session preview and local export."""

from datetime import datetime
from html import escape

from PySide6.QtCore import QSignalBlocker
from PySide6.QtWidgets import QCheckBox, QLineEdit, QWidget

from backend.app.config import MODEL_FEATURE_COUNT
from backend.app.services.report_summary import report_identity
from .api import UploadProgress
from .design import Card, ResultsTable, button, combo, field, text
from .network import constrained, plain
from .presentation import MODES, number
from .qt_base import PaginatedPage, TableEditor, row, select_value


class Reports(PaginatedPage):
    def __init__(self, app):
        super().__init__(
            app,
            "reports",
            "Báo cáo",
            "Xuất kết quả đã hoàn tất thành CSV, XLSX hoặc PDF. Nguồn dữ liệu và phạm vi giữ lại luôn được ghi rõ.",
        )
        self.pending_job = self.detection_id = self.transfer = None
        self.jobs = {}
        self.export_attempt = None
        self.report_rows = []
        self.capabilities = {}
        self.loaded_jobs = False
        form = Card("Phiên đã hoàn tất")
        self.query = QLineEdit()
        self.query.setMaxLength(128)
        self.query.setPlaceholderText("Tên phiên, tệp, Wi-Fi hoặc mã phiên")
        self.query.setAccessibleName("Tìm phiên để xuất báo cáo")
        self.query.setClearButtonEnabled(True)
        self.query.textChanged.connect(self.search_changed)
        self.search_timer = self.debounce(self.query, self.refresh)
        self.job = constrained(combo([]))
        self.job.setAccessibleName("Phiên đã hoàn tất")
        self.job.setPlaceholderText("Phiên đã hoàn tất")
        self.search_button = button("Tìm phiên", None, "filter")
        self.search_button.setCheckable(True)
        self.search_button.toggled.connect(self.toggle_search)
        self.query.hide()
        selector = row(self.query, self.job, self.search_button)
        selector.setStretch(0, 2)
        selector.setStretch(1, 3)
        form.box.addLayout(selector)
        self.preview = plain("", None)
        form.box.addWidget(self.preview)
        self.scope = combo([
            ("Tóm tắt AI", "ai_summary"), ("Tóm tắt kết quả", "summary"),
            ("Chi tiết kỹ thuật", "retained_detections"), ("Cảnh báo chi tiết", "threat_events"),
        ])
        self.format = combo([("CSV báo cáo", "csv"), ("PDF (A4)", "pdf"), ("Excel (XLSX)", "xlsx"),
                             (f"CSV {MODEL_FEATURE_COUNT} đặc trưng · nhập lại", "analysis")])
        options = row()
        field(options, "Nội dung", self.scope)
        field(options, "Định dạng", self.format)
        self.options = QWidget()
        options.setContentsMargins(0, 0, 0, 0)
        self.options.setLayout(options)
        form.box.addWidget(self.options)
        self.redact = QCheckBox("Ẩn tên tệp và định danh mạng trên bản trình chiếu")
        self.redact.setToolTip("Chỉ áp dụng lên bản tóm tắt. Giữ mã phiên và thời gian để đối chiếu.")
        self.example = QCheckBox()
        form.box.addWidget(self.redact)
        form.box.addWidget(self.example)
        self.reimport = plain()
        self.capability = plain("", "warn")
        self.create_button = button("Tạo báo cáo", self.create, "reports", "primary")
        self.cancel_button = button("Hủy xuất", self.cancel)
        self.analysis_button = button("Phân tích tệp", lambda: self.app.navigate("analysis"), "analysis")
        actions = row(self.reimport, self.capability)
        actions.setStretch(0, 1)
        actions.setStretch(1, 1)
        actions.addWidget(self.cancel_button)
        actions.addWidget(self.create_button)
        actions.addWidget(self.analysis_button)
        form.box.addLayout(actions)
        self.form = form
        self.new_button = button("Tạo báo cáo", self.open_form, "reports", "primary")
        self.close_form_button = button("Đóng", self.close_form)
        listing = Card()
        listing_head = row(text("Báo cáo đã tạo", "section"))
        listing_head.addStretch()
        listing_head.addWidget(self.new_button)
        listing.box.addLayout(listing_head)
        self.table = ResultsTable(
            [
                ("filename", "Tên báo cáo", 240, 12),
                ("ssid", "Tên Wi-Fi", 120, 6),
                ("format", "Định dạng", 88, 1),
                ("report_content", "Nội dung", 170, 4),
                ("status", "Trạng thái", 104, 2),
                ("created_date", "Tạo lúc", 138, 2),
                ("download", "Tải", 66, 1),
            ],
            "Chưa có báo cáo.", self.viewport(), color_by="status", visible_rows=12,
        )
        # Keep the status beside the filename even when the table needs horizontal scrolling.
        self.table.table.horizontalHeader().moveSection(4, 1)
        self.table.search.setPlaceholderText("Tìm trong trang báo cáo đang xem")
        self.empty_reports = plain("Đang đọc danh sách báo cáo…")
        listing.box.addWidget(self.empty_reports)
        listing.box.addWidget(self.table)
        self.table.hide()
        self.download_button = button("Lưu tệp về máy", self.download, "download")
        self.editor = TableEditor(self.table, self.delete, normal_controls=(self.download_button,))
        self.editor.edit.clicked.connect(self.update_actions)
        self.editor.cancel.clicked.connect(self.update_actions)
        actions = row(self.download_button, self.editor)
        actions.addStretch()
        self.pager(actions, self.page)
        self.list_actions = QWidget()
        actions.setContentsMargins(0, 0, 0, 0)
        self.list_actions.setLayout(actions)
        self.list_actions.hide()
        listing.box.addWidget(self.list_actions)
        self.table.table.selectionModel().selectionChanged.connect(self.update_actions)
        self.table.table.clicked.connect(self.row_action)
        self.format.currentIndexChanged.connect(self.format_changed)
        self.scope.currentIndexChanged.connect(self.format_changed)
        self.job.currentIndexChanged.connect(self.change_job)
        self.redact.toggled.connect(self.update_actions)
        self.format_changed()
        self.box.addWidget(listing)
        close_row = row(self.close_form_button)
        close_row.addStretch()
        form.box.addLayout(close_row)
        self.box.addWidget(form)
        self.form.hide()
        self.finish()

    def discard_sessions(self, keys):
        if self.pending_job in keys:
            with QSignalBlocker(self.job):
                self.job.setCurrentIndex(-1)
            self.detection_id = None
            self.update_actions()
        if self.export_attempt and self.export_attempt.get("job_id") in keys and not self.creating():
            self.export_attempt = None
        if self.editor.editing:
            self.editor.set_editing(False)
        self.refresh()

    def open_form(self):
        self.form.show()
        if self.job.currentData():
            self.job.setFocus()

    def close_form(self):
        self.form.hide()

    def row_action(self, index):
        if self.table.columns[index.column()][0] != "download":
            return
        self.table.table.selectRow(index.row())
        if self.table.current().get("status") == "ready":
            self.download()

    def select_job(self, key, detection_id=None):
        self.form.show()
        with QSignalBlocker(self.query):
            self.query.clear()
        self.search_timer.stop()
        self.search_button.setChecked(False)
        self.pending_job, self.detection_id = key, detection_id
        self.example.setChecked(detection_id is not None)
        if detection_id is not None:
            self.example.setText(f"Kèm ví dụ TreeSHAP của mẫu có mã {detection_id}")
        with QSignalBlocker(self.job):
            self.job.setCurrentIndex(-1)
        self.loaded_jobs = False
        if self.format.currentData() == "analysis":
            select_value(self.format, "csv")
        select_value(self.scope, "ai_summary")
        self.format_changed()
        self.verticalScrollBar().setValue(0)
        self.refresh()

    def toggle_search(self, opened):
        self.search_button.setText("Đóng tìm kiếm" if opened else "Tìm phiên")
        self.query.setVisible(opened)
        if opened:
            self.query.setFocus()
        elif self.query.text():
            # Clearing the search must keep the session and its chosen example.
            with QSignalBlocker(self.query):
                self.query.clear()
            self.search_timer.stop()
            self.refresh()

    def search_changed(self):
        self.pending_job = self.detection_id = None
        self.loaded_jobs = False
        with QSignalBlocker(self.job):
            self.job.clear()
        self.jobs.clear()
        self.job.setPlaceholderText("Đang tìm phiên…")
        self.update_actions()

    def change_job(self):
        key = self.job.currentData()
        if key != self.pending_job:
            self.detection_id = None
        self.pending_job = key
        self.format_changed()

    def format_changed(self):
        analysis = self.format.currentData() == "analysis"
        pdf = self.format.currentData() == "pdf"
        with QSignalBlocker(self.scope):
            if analysis:
                select_value(self.scope, "retained_detections")
            elif pdf and self.scope.currentData() not in ("ai_summary", "threat_events"):
                select_value(self.scope, "threat_events")
            for index in (1, 2):
                self.scope.model().item(index).setEnabled(not pdf)
            self.scope.setItemText(2, f"{MODEL_FEATURE_COUNT} đặc trưng AWID 2" if analysis else "Chi tiết kỹ thuật")
            self.scope.setItemText(3, "Phân tích an toàn mạng" if pdf else "Cảnh báo chi tiết")
        self.update_actions()

    def page_parameters(self):
        return dict(**super().page_parameters(), wanted=self.pending_job, term=self.query.text().strip())

    def load_page(self, wanted=None, term="", **params):
        api = self.app.api
        options = dict(status="complete", session_list="true", limit=200)
        jobs = api.get("/api/analysis/jobs", q=term, **options)
        if wanted and not any(item["id"] == wanted for item in jobs["items"]):
            extra = api.get("/api/analysis/jobs", q=wanted, **options)
            jobs["items"][:0] = [item for item in extra["items"] if item["id"] == wanted]
        return (api.get("/api/reports", **params), jobs, api.get("/api/reports/capabilities"))

    def received(self, value):
        reports, jobs, capabilities = value
        if reports["offset"] and reports["offset"] >= reports["total"]:
            self.offset = max(0, (reports["total"] - 1) // reports["limit"] * reports["limit"])
            self.refresh()
            return
        self.loaded_jobs = True
        self.report_rows = reports["items"]
        self.capabilities = capabilities
        self.page_info(reports)
        rows = {item["id"]: item for item in jobs["items"]}
        with QSignalBlocker(self.job):
            if rows != self.jobs:
                self.jobs = rows
                self.job.clear()
                for key, item in rows.items():
                    name = item.get("name") or item["filename"]
                    self.job.addItem(f"{key[:8]}   ·   {name}", key)
            self.job.setCurrentIndex(self.job.findData(self.pending_job) if self.pending_job else -1)
        for fmt in ("pdf", "xlsx"):
            self.format.model().item(self.format.findData(fmt)).setEnabled(bool(capabilities.get(fmt)))
        self.job.setPlaceholderText("Chọn phiên…" if rows else "Không có phiên phù hợp")
        self.format_changed()
        self.show_reports()

    def creating(self):
        return bool(self.export_attempt and self.export_attempt["status"] == "building")

    def show_reports(self):
        rows = self.report_rows
        if self.export_attempt:
            rows = [self.export_attempt, *rows]
        display = []
        for item in rows:
            row = {**item, **report_identity(item)}
            try:
                stamp = datetime.fromisoformat(row["created_at"]).astimezone()
                row["created_date"] = stamp.strftime("%d/%m/%Y %H:%M")
            except (KeyError, TypeError, ValueError, OverflowError, OSError):
                row["created_date"] = "—"
            row["download"] = "Tải" if row.get("status") == "ready" else "—"
            display.append(row)
        self.table.set(display)
        self.empty_reports.setText("Chưa có báo cáo.")
        self.empty_reports.setVisible(not rows)
        self.table.setVisible(bool(rows))
        self.list_actions.setVisible(bool(rows))
        self.update_actions()

    def update_actions(self):
        item = self.table.current()
        busy = self.transfer is not None
        self.download_button.setEnabled(item.get("status") == "ready" and not busy)
        self.editor.edit.setEnabled(bool(self.table.model.rows) and not busy)
        key = self.job.currentData()
        job = self.jobs.get(key, {})
        network = job.get("analysis_mode") in ("network", "insufficient")
        self.scope.setItemText(0, "Tóm tắt mạng" if network else "Tóm tắt AI")
        fmt = self.format.currentData()
        summary = self.scope.currentData() == "ai_summary"
        self.redact.setVisible(summary and bool(key))
        self.example.setVisible(summary and self.detection_id is not None and key == self.pending_job)
        self.cancel_button.setVisible(busy)
        self.cancel_button.setEnabled(busy and not self.transfer.cancelled.is_set())
        for widget in (self.job, self.query, self.search_button, self.redact, self.example):
            widget.setEnabled(not busy)
        self.options.setVisible(bool(key))
        self.format.setEnabled(not busy)
        self.scope.setEnabled(fmt != "analysis" and not busy)
        problem = ""
        if fmt == "analysis" and key:
            if network:
                problem = "Phiên chỉ có lưu lượng mạng. Chọn CSV báo cáo để đọc thống kê TCP/IP."
            elif not job.get("has_vectors", True):
                problem = "Không còn vector AWID 2. Cần phân tích lại tệp nguồn trước khi xuất CSV dữ liệu."
        if fmt in ("xlsx", "pdf") and not self.capabilities.get(fmt, True):
            problem = "Thiếu thư viện hoặc phông chữ cho định dạng đã chọn. Hãy chọn CSV báo cáo."
        self.capability.setText(problem)
        self.capability.setVisible(bool(problem))
        self.reimport.setVisible(not problem)
        self.reimport.setText({
            "analysis": f"CSV nhập lại giữ thứ tự {MODEL_FEATURE_COUNT} đặc trưng, "
                        "không kèm nhãn hay định danh mạng.",
            "csv": "CSV dùng để đọc thống kê mạng." if network else
                   "CSV báo cáo chỉ để đọc. Phiên này không còn dữ liệu để nhập lại." if not job.get("has_vectors", True) else
                   f"CSV chỉ để đọc. Để nhập lại, chọn CSV {MODEL_FEATURE_COUNT} đặc trưng.",
            "xlsx": "Bảng Excel giữ số liệu và các nhóm đã chọn.",
            "pdf": "PDF khổ A4. Bản tóm tắt chỉ gồm số liệu và ví dụ đã chọn." if summary else
                   f'PDF khổ A4, tối đa {self.capabilities.get("pdf_event_limit", "—")} cảnh báo.',
        }[fmt] if key else "")
        if job:
            stamp = job.get("session_at") or job.get("created_at")
            when = datetime.fromisoformat(stamp).astimezone().strftime("%d/%m/%Y %H:%M:%S") if stamp else "—"
            pieces = []
            if job.get("network_packets") is not None:
                pieces.append(f'Gói còn lưu {number(job.get("retained_packets"))}/{number(job["network_packets"])}')
            if not network:
                total = job.get("wireless_samples")
                if total is None and job.get("kind") == "csv":
                    total = job.get("samples")
                pieces.append(f'Chi tiết Wi-Fi còn lưu {number(job.get("retained_rows"))}/{number(total)}')
            context = [MODES.get(job.get("mode"), "—"), when]
            self.preview.setText("   ·   ".join(context + pieces))
            name = job.get("name") or job["filename"]
            self.job.setToolTip(escape(name) + " · " + key)
            self.job.setAccessibleDescription(name + " · " + key)
            self.preview.setToolTip(key)
        else:
            self.job.setToolTip("")
            self.job.setAccessibleDescription("")
            self.preview.setToolTip("")
            self.preview.setText(
                "Đang đọc danh sách phiên…" if not self.loaded_jobs else
                "Không tìm thấy phiên đã chọn trong các phiên hoàn tất. Hãy chọn lại." if self.pending_job else
                "Chọn phiên để xem số dòng còn lưu." if self.jobs else
                "Không tìm thấy phiên theo bộ lọc." if self.query.text() else
                "Chưa có phiên hoàn tất. Hãy phân tích một tệp để tạo báo cáo."
            )
        first_run = (self.loaded_jobs and not self.jobs and not self.pending_job
                     and not self.search_button.isChecked() and not self.query.text() and not busy)
        show_picker = not first_run and (self.loaded_jobs or self.search_button.isChecked() or bool(key))
        self.job.setVisible(show_picker)
        self.search_button.setVisible(show_picker)
        self.analysis_button.setVisible(first_run)
        self.create_button.setVisible(bool(key))
        self.create_button.setEnabled(bool(key) and not problem and not busy and not self.editor.editing)

    def cancel(self):
        if self.transfer:
            self.transfer.cancel()
            self.update_actions()

    def create(self):
        if not self.create_button.isEnabled():
            return
        key = self.job.currentData()
        job = self.jobs.get(key, {})
        body = {"job_id": key, "scope": self.scope.currentData(), "format": self.format.currentData()}
        if body["format"] == "analysis":
            body.update(scope="retained_detections", format="csv", layout="analysis")
        elif body["scope"] in ("summary", "ai_summary"):
            body.update(layout=body["scope"], scope="retained_detections")
            if body["layout"] == "ai_summary":
                body["redact_network"] = self.redact.isChecked()
                if self.example.isChecked() and self.detection_id is not None and key == self.pending_job:
                    body["detection_id"] = self.detection_id
        attempt = dict(body, id="pending", created_at=datetime.now().astimezone().isoformat(),
                       ssid=job.get("ssid"), status="building",
                       metadata={"layout": body.get("layout", "technical"), "analysis_version": 2,
                                 "redact_network": body.get("redact_network"),
                                 "network_only": job.get("analysis_mode") in ("network", "insufficient")})
        self.transfer = transfer = UploadProgress()

        def created(report):
            self.transfer = self.export_attempt = None
            previous = self.report_rows if not self.offset else []
            self.report_rows = [report, *previous][:self.app.page_size]
            self.offset = 0
            self.table.search.clear()
            self.form.hide()
            self.show_reports()
            self.app.notify("Đã tạo báo cáo. Chọn báo cáo trong danh sách để lưu tệp về máy.")
            self.refresh()

        def failed(exc):
            self.transfer = None
            if transfer.cancelled.is_set():
                self.export_attempt = None
                self.app.notify("Đã yêu cầu hủy. Kiểm tra danh sách nếu báo cáo vừa hoàn tất.")
                self.refresh()
            else:
                attempt["status"] = "failed"
                message = {
                    "report_busy": "Đang có một báo cáo khác được xuất. Hãy chờ hoàn tất.",
                    "report_quota": "Kho báo cáo đã hết dung lượng. Các báo cáo trước vẫn được giữ.",
                    "not_found": "Phiên hoặc ví dụ đã chọn không còn được lưu. Hãy chọn lại.",
                    "job_state": "Phiên phải hoàn tất trước khi có thể xuất báo cáo.",
                    "pdf_unavailable": "Thiếu thư viện hoặc phông chữ để tạo PDF.",
                }.get(getattr(exc, "code", None), str(exc))
                self.app.error(RuntimeError(f"Không thể tạo báo cáo. {message}"))
            self.show_reports()

        self.export_attempt = attempt
        self.table.search.clear()
        self.show_reports()
        if not self.app.work("reports:create", lambda: self.app.api.request("POST", "/api/reports", body, transfer=transfer),
                             created, failed):
            failed("Dịch vụ chưa sẵn sàng.")

    def download(self):
        from .qt_pages import save_file

        item = self.table.current()
        if item.get("status") != "ready" or self.transfer:
            return
        try:
            path = save_file(self, item["filename"])
        except (OSError, ValueError) as exc:
            self.app.error(exc)
            return
        if not path:
            return
        self.transfer = transfer = UploadProgress()
        self.update_actions()

        def done(_result):
            self.transfer = None
            self.update_actions()
            self.app.notify("Đã lưu báo cáo tại thư mục đã chọn.")

        def failed(exc):
            self.transfer = None
            self.update_actions()
            if transfer.cancelled.is_set():
                self.app.notify("Đã hủy tải báo cáo.")
            else:
                self.app.error(exc)

        if not self.app.work("reports:download", lambda: self.app.api.download(item["id"], path, transfer=transfer),
                             done, failed):
            failed(RuntimeError("Dịch vụ chưa sẵn sàng."))

    def delete(self, keys):
        extra = ("pending",) if self.export_attempt and not self.creating() else ()
        self.delete_items(keys, endpoint="/api/reports", noun="báo cáo", finished=self.deleted, extra=extra)

    def deleted(self, removed):
        if "pending" in removed:
            self.export_attempt = None
        self.refresh()


