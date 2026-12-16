"""Edit detector settings with explicit controls and server-side validation."""

from PySide6.QtWidgets import QDoubleSpinBox, QGridLayout, QLineEdit, QSpinBox, QWidget
from .design import Card, button, text
from .network import plain
from .qt_base import disclosure, row

ADDRESSES = {"local_networks":"Mạng nội bộ (CIDR)", "trusted_dns":"Máy chủ DNS tin cậy", "gateways":"IP gateway"}
NUMBERS = {"window":"Cửa sổ phân tích (s)", "cooldown":"Chờ lặp cảnh báo (s)", "flow_timeout":"Hết hạn luồng (s)",
           "dns_timeout":"Chờ DNS (s)", "max_flows":"Số luồng hoạt động tối đa"}
RULES = {"arp_changes":"Đổi MAC", "arp_replies":"Phản hồi ARP", "gratuitous_arp":"Gratuitous ARP", "syn":"SYN",
         "dns_unmatched":"DNS không khớp", "dns_tunnel":"Truy vấn tên miền", "ports":"Cổng khác nhau",
         "icmp":"ICMP", "udp":"UDP", "dns_flood":"Tần suất DNS", "rst":"RST", "volume_bytes":"Lưu lượng (byte)"}


class DetectorSettings(Card):
    def __init__(self, page):
        super().__init__("Quy tắc mạng")
        self.page = page
        self.data = None
        self.inputs = {}
        self.box.addWidget(plain("Phân cách các địa chỉ bằng dấu phẩy. Để trống nếu chưa xác định phạm vi. Áp dụng cho phiên mới."))
        for key, title in ADDRESSES.items():
            self.box.addWidget(text(title, "muted"))
            control = QLineEdit()
            control.setAccessibleName(title)
            self.inputs[key] = control
            self.box.addWidget(control)
        self.options = QWidget()
        self.grid = QGridLayout(self.options)
        self.box.addWidget(disclosure("Giới hạn và ngưỡng phát hiện", self.options))
        self.box.addWidget(self.options)
        self.save_button = button("Lưu quy tắc", self.save, "check")
        self.save_button.setEnabled(False)
        self.undo = button("Hủy thay đổi", lambda: self.received(self.data))
        self.undo.setEnabled(False)
        self.box.addLayout(row(self.undo, self.save_button))

    def load(self):
        if self.data is None:
            self.page.request("detector-settings", lambda: self.page.app.api.get("/api/network/config"), self.received)

    def received(self, data):
        self.data = data
        for key in ADDRESSES:
            self.inputs[key].setText(", ".join(data.get(key) or []))
        names = {**NUMBERS, **{k:RULES.get(k, k) for k in data.get("thresholds", {})}}
        for i, (key, title) in enumerate(names.items()):
            value = data.get(key, data.get("thresholds", {}).get(key))
            if not isinstance(value, (int, float)) or value > 2**31-1:
                continue
            if key not in self.inputs:
                time_value = key in ("window", "dns_timeout", "flow_timeout", "cooldown")
                control = QDoubleSpinBox() if time_value else QSpinBox()
                control.setAccessibleName(title)
                maximum = 300 if key in ("window", "dns_timeout") else 3600 if time_value else 50000 if key == "max_flows" else 10**9
                control.setRange(1, maximum)
                self.grid.addWidget(plain(title), i//2, 2*(i%2))
                self.grid.addWidget(control, i//2, 2*(i%2)+1)
                self.inputs[key] = control
            self.inputs[key].setValue(value)
        self.undo.setEnabled(True)
        self.save_button.setEnabled(not self.page.busy_jobs())

    def save(self):
        if self.data is None or self.page.busy_jobs():
            self.page.app.notify("Chờ tác vụ hoàn tất rồi lưu quy tắc.", True)
            return
        body = {**self.data, "thresholds":dict(self.data.get("thresholds") or {})}
        for key, item in self.inputs.items():
            if key in ADDRESSES:
                body[key] = [s.strip() for s in item.text().split(",") if s.strip()]
            elif key in NUMBERS:
                body[key] = item.value()
            else:
                body["thresholds"][key] = item.value()
        self.setEnabled(False)
        def failed(exc):
            self.setEnabled(True)
            self.page.app.error(exc)

        def saved(data):
            self.setEnabled(True)
            self.received(data)
            self.page.app.notify("Đã lưu quy tắc cho các phiên mới.")
        if not self.page.request("save-detectors", lambda: self.page.app.api.request("PUT", "/api/network/config", body), saved, failed):
            failed(RuntimeError("Chưa kết nối dịch vụ. Các thay đổi vẫn được giữ."))
