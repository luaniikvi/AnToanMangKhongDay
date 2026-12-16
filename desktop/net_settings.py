"""Edit detector settings with explicit controls and server-side validation."""

from PySide6.QtWidgets import QDoubleSpinBox, QGridLayout, QLineEdit, QSpinBox, QWidget
from .design import Card, button, field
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
        super().__init__("Phạm vi mạng")
        self.page = page
        self.data = None
        self.inputs = {}
        self.box.addWidget(plain("Mỗi ô nhận tối đa 12 địa chỉ, ngăn cách bằng dấu phẩy. Có thể để trống."))
        addresses = row()
        for key, title in ADDRESSES.items():
            control = QLineEdit()
            control.textChanged.connect(self.update_actions)
            self.inputs[key] = control
            field(self.box if key == "local_networks" else addresses, title, control)
        self.box.addLayout(addresses)
        self.options = QWidget()
        self.grid = QGridLayout(self.options)
        self.box.addWidget(disclosure("Giới hạn và ngưỡng phát hiện", self.options))
        self.box.addWidget(self.options)
        self.save_button = button("Lưu quy tắc", self.save, "check", "primary")
        self.undo = button("Hủy thay đổi", lambda: self.received(self.data), variant="ghost")
        self.state = plain("Đang đọc quy tắc…")
        actions = row(self.state, self.undo, self.save_button)
        actions.setStretch(0, 1)
        self.box.addLayout(actions)
        self.update_actions()
        self.setEnabled(False)

    def load(self):
        if self.data is None:
            self.page.request("detector-settings", lambda: self.page.app.api.get("/api/network/config"), self.received)

    def received(self, data):
        self.data = None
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
                control.valueChanged.connect(self.update_actions)
                maximum = 300 if key in ("window", "dns_timeout") else 3600 if time_value else 50000 if key == "max_flows" else 10**9
                control.setRange(1, maximum)
                self.grid.addWidget(plain(title), i//2, 2*(i%2))
                self.grid.addWidget(control, i//2, 2*(i%2)+1)
                self.inputs[key] = control
            self.inputs[key].setValue(value)
        self.data = data
        self.setEnabled(True)
        self.update_actions()

    def update_actions(self):
        loaded = self.data is not None
        changed = loaded and self.payload() != self.data
        busy = self.page.busy_jobs()
        self.save_button.setVisible(changed)
        self.save_button.setEnabled(loaded and not busy)
        self.undo.setVisible(changed)
        self.state.setText("Mất kết nối. Chưa thể lưu quy tắc." if self.page.app.disconnected else
                           "Đang đọc quy tắc…" if not loaded else
                           "Chờ tác vụ kết thúc rồi lưu quy tắc." if busy else
                           "Các quy tắc đã lưu áp dụng cho phiên mới.")

    def payload(self):
        body = {**self.data, "thresholds":dict(self.data.get("thresholds") or {})}
        for key, item in self.inputs.items():
            if key in ADDRESSES:
                body[key] = [s.strip() for s in item.text().split(",") if s.strip()]
            elif key in NUMBERS:
                body[key] = item.value()
            else:
                body["thresholds"][key] = item.value()
        return body

    def save(self):
        if self.data is None or self.page.busy_jobs():
            self.page.app.notify("Chờ tác vụ hoàn tất rồi lưu quy tắc.", True)
            return
        body = self.payload()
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
