"""Native capture inspection. Queries, evidence and counts all come from the local API."""

import json
from datetime import datetime
from html import escape

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QGridLayout, QHeaderView, QLineEdit, QPlainTextEdit,
    QSizePolicy, QTabBar, QVBoxLayout, QWidget,
)

from .api import ApiError
from .design import Card, Chart, DataTable, ResultsTable, button, combo, text, wrap_long_words
from .presentation import MODES as ORIGINS, number, cell
from .qt_base import Page, disclosure, page_buttons, row, select_value, size_dialog, update_pager

TABLES = {
    "packets": ("Gói tin", "number timestamp src_ip src_port dst_ip dst_port protocol length flags interface"),
    "flows": ("Luồng", "flow_id start src_ip src_port dst_ip dst_port protocol packets bytes duration state"),
    "dns": ("DNS", "number timestamp response domain query_type client server rcode response_ms answers"),
    "arp": ("ARP", "number timestamp src_ip sender_mac dst_ip target_mac opcode gratuitous interface"),
    "devices": ("Thiết bị", "device interface vlan packets bytes protocols peers queries baseline_bps latest_bps"),
    "links": ("Liên kết", "src_ip dst_ip src_mac dst_mac protocol packets bytes interface vlan basis"),
    "events": ("Cảnh báo", "timestamp title category severity source src_ip dst_ip flow_id"),
    "incidents": ("Nhóm sự kiện", "timestamp title severity sources src_ip dst_ip basis"),
    "predictions": ("AI mạng", "flow_id label score src_ip dst_ip version"),
}
HEADERS = dict(
    number="Gói", timestamp="Thời gian thu", start="Bắt đầu", src_ip="IP nguồn", dst_ip="IP đích", src_port="Cổng nguồn",
    dst_port="Cổng đích", length="Byte", packets="Gói", bytes="Byte", protocol="Giao thức",
    interface="Thiết bị thu", flags="Cờ TCP", duration="Giây", state="Trạng thái", flow_id="Luồng",
    response="Chiều", domain="Tên miền", query_type="Loại", client="Máy trạm", server="Máy chủ",
    rcode="Phản hồi", response_ms="Độ trễ (ms)", answers="Địa chỉ trả về", opcode="Opcode",
    sender_mac="MAC gửi", target_mac="MAC đích", gratuitous="Tự thông báo", title="Dấu hiệu",
    category="Nhóm", severity="Ưu tiên", source="Phát hiện bởi", sources="Phát hiện bởi", basis="Cơ sở liên kết",
    label="Dự đoán", score="Điểm mô hình", version="Phiên bản", condition="Điều kiện",
    evidence="Bằng chứng", false_positives="Khả năng dương tính giả", recommendation="Khuyến nghị",
    confidence="Độ tin cậy", explanation="Đóng góp đặc trưng", threshold="Ngưỡng", window="Cửa sổ (s)",
    src_mac="MAC nguồn", dst_mac="MAC đích", device="Thiết bị", vlan="VLAN", protocols="Giao thức",
    peers="Đầu xa", queries="Truy vấn", baseline_bps="Nền (bit/s)", latest_bps="Gần nhất (bit/s)",
)
SOURCES = {"rule": "Quy tắc", "statistical": "Thống kê", "network_ai": "AI mạng", "wifi_ai": "AI Wi-Fi"}
GROUPS = ["TCP/IP", "ARP", "DNS", "Wi-Fi"]
MODES = {"network": "TCP/IP", "hybrid": "Kết hợp", "wireless": "Wi-Fi", "insufficient": "Thiếu dữ liệu"}
RANKS = [
    ("Giao thức chính", "protocols"), ("Từng lớp, có thể trùng gói", "layers"),
    ("Dung lượng theo lớp (byte)", "layer_bytes"), ("IP nguồn (byte)", "top_sources"),
    ("IP đích (byte)", "top_destinations"), ("Thiết bị (byte)", "top_devices"),
    ("Cổng đích", "top_ports"), ("Bất thường TCP", "tcp_errors"), ("Hướng truyền (byte)", "direction_bytes"),
    ("Tên miền", "top_domains"), ("Máy chủ DNS", "top_servers"), ("Thiết bị truy vấn", "top_clients"),
    ("Mã phản hồi", "rcodes"), ("Loại truy vấn", "types"), ("Độ trễ (ms)", "latency_ms"),
    ("Kết quả DNS", "outcomes"),
]


def plain(value="", role="muted", wrap=True):
    widget = text(value, role, wrap)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    return widget


def display(value):
    if value is None or value == "":
        return "—"
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, indent=2)
    return str(value)


def clock(value):
    try:
        return datetime.fromtimestamp(value).strftime("%d/%m %H:%M:%S.%f")[:-3]
    except (TypeError, ValueError, OSError, OverflowError):
        return "—"


def ratio(n):
    return f"{n:.1%}".replace(".", ",") if n is not None else "—"


def summary_text(data, dns=False):
    d = data.get("dns") or {}
    if dns:
        return (
            f"{number(d.get('queries'))} truy vấn  ·  {number(d.get('responses'))} phản hồi  ·  "
            f"{number(d.get('matched'))} đã ghép  ·  {number(d.get('unanswered'))} chưa có phản hồi"
        )
    return (
        f"{number(data.get('packets'))} gói  ·  {number(data.get('bytes'))} byte  ·  "
        f"{number(data.get('devices'))} thiết bị gửi  ·  {number(data.get('macs'))} MAC  ·  "
        f"{number(data.get('flows'))} luồng  ·  {number(d.get('queries'))} truy vấn DNS"
    )


def totals(data, dns=False):
    if dns:
        d = data.get("dns") or {}
        return (
            f"Trong các cặp có mã phản hồi, {ratio(d.get('success_rate'))} thành công, {ratio(d.get('failure_rate'))} lỗi.\n"
            f"mDNS có {number(d.get('mdns_queries'))} truy vấn và {number(d.get('mdns_responses'))} phản hồi. "
            "Truy vấn qua DoH và DoT có thể bị ẩn."
        )

    def fmt(k):
        n = data.get(k)
        return f"{n:,.2f}".translate(str.maketrans(".,", ",.")) if n is not None else "—"
    alerts = data.get("alerts")
    return (
        f"{fmt('packets_per_second')} gói/s  ·  {fmt('bytes_per_second')} byte/s  ·  {fmt('bits_per_second')} bit/s\n"
        f"Trung bình {fmt('average_length')} byte/gói  ·  {number(data.get('source_ips'))} IP nguồn  ·  "
        f"{number(data.get('destination_ips'))} IP đích\n"
        "Cảnh báo theo nhóm    " + "    ".join(f"{key}  {number(alerts.get(key, 0) if alerts is not None else None)}" for key in GROUPS)
    )


def constrained(widget):
    widget.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
    widget.setMinimumContentsLength(8)
    widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
    return widget


def edit(prompt, limit=128):
    value = QLineEdit()
    value.setPlaceholderText(prompt)
    value.setAccessibleName(prompt)
    value.setMaxLength(limit)
    value.setClearButtonEnabled(True)
    return value


class Traffic(QWidget):
    """One time chart plus one selected ranking, scoped to a single capture."""

    def __init__(self):
        super().__init__()
        self.data = {}
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(20)
        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        self.caption = plain()
        grid.addWidget(self.caption, 0, 0)
        self.chart = Chart("bars")
        self.chart.setMinimumHeight(164)
        grid.addWidget(self.chart, 1, 0)
        self.select = constrained(combo(RANKS))
        self.select.setAccessibleName("Thống kê theo nhóm")
        self.select.currentIndexChanged.connect(self.rank)
        grid.addWidget(self.select, 0, 1)
        self.ranking = DataTable([("name", "Nhóm"), ("value", "Giá trị")], "Chưa có quan sát", height=164)
        self.ranking.search.hide()
        self.ranking.table.verticalHeader().setDefaultSectionSize(30)
        grid.addWidget(self.ranking, 1, 1)
        self.dns = None

    def show_data(self, data, dns=False):
        self.data = data
        if self.dns != dns:
            select_value(self.select, "top_domains" if dns else "protocols")
            self.dns = dns
        key = "queries" if dns else "bytes"
        title = "Truy vấn DNS" if dns else "Lưu lượng (byte)"
        self.caption.setText(f"{title} · khoảng {number(data.get('bin_seconds'))} giây có gói")
        points = data.get("timeline") or []
        points = [p for p in points if p.get(key) is not None and p.get("timestamp") is not None]
        self.chart.set([p[key] for p in points], [clock(p["timestamp"]).split()[-1] for p in points])
        self.rank()

    def rank(self):
        d = self.data.get("dns") or {}
        key = self.select.currentData()
        values = self.data.get(key) or d.get(key) or {}
        if key == "outcomes" and d:
            values = {name: d[key] for name, key in (("Thành công", "success"), ("Thất bại", "failure"))
                      if d.get(key) is not None}
        total = self.data.get("packets") if key in ("layers", "protocols") else None
        rows = sorted(values.items(), key=lambda pair: -pair[1])
        self.ranking.set([dict(name=k, value=number(n) + (f" ({n/total:.1%})" if total else "")) for k, n in rows])


def audit_text(audit):
    lines = [
        audit.get("reason", ""),
        f"Khung dữ liệu bảo vệ {number(audit.get('protected'))} / đọc được {number(audit.get('readable'))} / "
        f"chưa đọc được {number(audit.get('unreadable'))} / giải mã {number(audit.get('decrypted'))} "
        f"({ratio(audit.get('success_rate'))})",
    ]
    scope = audit.get("scope") or {}
    if scope.get("device"):
        lines.append(f"Phạm vi BSSID {scope.get('bssid')} / thiết bị {scope.get('device')}")
    for item in audit.get("networks") or []:
        lines.extend([
            "", f"{item.get('ssid') or 'SSID chưa rõ'}    {item.get('bssid')}    {item.get('security')} "
            + " / ".join(item.get("authentication") or []),
            "Cipher " + ", ".join(item.get("ciphers") or []) + " / AKM " + ", ".join(item.get("akm") or [])
            + " / PMF " + display(item.get("pmf")), *(item.get("recommendations") or []),
        ])
    return "\n".join(lines)


class Network(Page):
    def __init__(self, app):
        super().__init__(app, "network", "Lưu lượng mạng", "Gói tin, luồng, DNS và cảnh báo theo từng phiên.")
        self.job_id, self.version, self.offset, self.params, self.job_query = None, 0, 0, {}, ""
        self.search_job = edit("Tên hoặc mã phiên")
        self.search_job.setToolTip("Tìm theo tên tệp, tên Wi-Fi, tên phiên hoặc mã phiên.")
        self.jobs = constrained(combo([]))
        self.jobs.setPlaceholderText("Chọn phiên")
        self.jobs.setAccessibleName("Phiên phân tích")
        self.jobs.currentIndexChanged.connect(self.choose)
        self.search_job.returnPressed.connect(self.find)
        self.report_link = button("Báo cáo", self.report, "reports")
        self.analysis_link = button("Kết quả Wi-Fi", self.analysis, "analysis")
        self.analysis_link.hide()
        self.report_link.setEnabled(False)
        self.search_job.hide()
        self.search_toggle = button("Tìm phiên", self.toggle_search, "filter")
        self.search_toggle.setCheckable(True)
        picker = row(self.jobs, self.search_toggle, self.search_job, self.report_link)
        picker.setStretch(0, 3)
        picker.setStretch(2, 2)
        self.box.addLayout(picker)
        self.session_title = ""
        self.updated_at = None
        self.scope = plain("Đang tải phiên…")
        scope_bar = row(self.scope, self.analysis_link)
        scope_bar.setStretch(0, 1)
        session = QVBoxLayout()
        session.setSpacing(6)
        session.addLayout(scope_bar)
        self.box.addLayout(session)
        self.missing = Card("Phiên này không còn lưu")
        self.missing_text = plain("")
        self.missing.box.addWidget(self.missing_text)
        self.missing_choice = constrained(combo([]))
        self.missing_choice.setAccessibleName("Phiên còn lưu")
        choose_other = button("Chọn phiên khác", self.choose_other, "check", "primary")
        missing_row = row(self.missing_choice, choose_other)
        missing_row.setStretch(0, 1)
        self.missing.box.addLayout(missing_row)
        self.missing.hide()
        self.box.addWidget(self.missing)
        self.empty_actions = QWidget()
        actions = row(button("Phân tích tệp", lambda: app.navigate("analysis"), "analysis", "primary"),
                      button("Mở Phát lại", self.open_replay, "play"))
        actions.addStretch()
        actions.setContentsMargins(0, 0, 0, 0)
        self.empty_actions.setLayout(actions)
        self.empty_actions.hide()
        self.box.addWidget(self.empty_actions)
        self.totals = plain("", None)
        self.totals.hide()
        session.addWidget(self.totals)
        self.overview = Card()
        self.traffic = Traffic()
        self.stats = plain()
        self.overview.box.addWidget(self.traffic)
        self.overview.box.addWidget(self.stats)
        self.traffic_toggle = disclosure("Biểu đồ và thống kê", self.overview)
        self.traffic_toggle.hide()
        self.audit = QPlainTextEdit()
        self.audit.setReadOnly(True)
        self.audit.setMinimumHeight(140)
        self.audit.setMaximumHeight(230)
        self.audit.setAccessibleName("Đánh giá bảo mật Wi-Fi")
        self.audit.hide()
        self.audit_toggle = disclosure("Bảo mật Wi-Fi", self.audit)
        self.audit_toggle.setToolTip("Xem phạm vi quan sát và giới hạn giải mã của phiên")
        self.audit_toggle.hide()
        self.audit_job = None
        sections = row(self.traffic_toggle, self.audit_toggle)
        sections.addStretch()
        session.addLayout(sections)
        self.box.addWidget(self.overview)
        self.box.addWidget(self.audit)
        self.box.setSpacing(10)
        self.panel = Card()
        self.box.addWidget(self.panel)
        self.tabs = QTabBar()
        self.tabs.setObjectName("networkTabs")
        self.tabs.setDrawBase(False)
        self.tabs.setUsesScrollButtons(True)
        self.tabs.setExpanding(False)
        self.tabs.setAccessibleName("Bảng dữ liệu trong phiên")
        for kind, (title, _) in TABLES.items():
            self.tabs.setTabData(self.tabs.addTab(title), kind)
        self.tabs.setElideMode(Qt.TextElideMode.ElideNone)
        self.panel.box.addWidget(self.tabs)
        self.query, self.ip, self.flow = edit("Tìm trong phiên"), edit("Địa chỉ IP", 64), edit("Mã luồng", 64)
        self.response = combo([("Hai chiều", None), ("Truy vấn", "false"), ("Phản hồi", "true")])
        self.response.setAccessibleName("Chiều của gói DNS")
        self.filters = QWidget()
        filters = QVBoxLayout(self.filters)
        filters.setContentsMargins(0, 0, 0, 0)
        self.category = combo([("Mọi nhóm", None)] + [(k,k) for k in GROUPS])
        self.source = combo([("Mọi nguồn", None)] + [(v,k) for k,v in SOURCES.items()])
        self.severity = combo([("Mọi mức độ", None), ("Cao", "high"), ("Trung bình", "medium"), ("Thấp", "low")])
        self.since, self.until = edit("Từ giờ máy (yyyy-mm-dd HH:mm:ss)"), edit("Đến giờ máy (yyyy-mm-dd HH:mm:ss)")
        filters.addLayout(row(self.category, self.source, self.severity))
        filters.addLayout(row(self.since, self.until))
        self.more_filters = QWidget()
        more = QVBoxLayout(self.more_filters)
        more.setContentsMargins(0, 0, 0, 0)
        more.setSpacing(8)
        more.addLayout(row(self.ip, self.flow, self.response))
        more.addWidget(self.filters)
        self.filter_toggle = disclosure("Lọc thêm", self.more_filters)
        self.filter_toggle.setToolTip("Lọc theo IP, luồng, chiều DNS, nhóm, nguồn, mức độ hoặc khoảng thời gian.")
        self.panel.box.addLayout(row(self.query, self.filter_toggle))
        self.panel.box.addWidget(self.more_filters)
        self.sort = combo([("Thời gian", "timestamp"), ("Dung lượng", "bytes"), ("Số gói", "packets"), ("Thời lượng", "duration")])
        self.desc = combo([("Tăng dần", "false"), ("Giảm dần", "true")])
        self.info = plain()
        self.grid = None
        detail = button("Chi tiết", self.inspect, "info")
        detail.setToolTip("Có thể nhấp đúp vào một dòng để xem chi tiết và lọc gói liên quan.")
        # One toolbar row keeps the packet table eight rows tall at 1366x768.
        self.footer = row(self.sort, self.desc, button("Áp dụng", self.apply, "filter", "primary"),
                          button("Đặt lại", self.reset), detail, self.info)
        self.footer.setStretch(5, 1)
        self.previous, self.next = page_buttons(self.footer, self.turn)
        self.panel.box.addLayout(self.footer)
        for field in (self.query, self.ip, self.flow, self.since, self.until):
            field.returnPressed.connect(self.apply)
        self.tabs.currentChanged.connect(self.change_table)
        self.change_table(0, refresh=False)
        self.params = {"sort": self.sort.currentData(), "desc": self.desc.currentData()}
        self.panel.hide()
        self.finish()

    def open_replay(self):
        self.app.pages["live"].tabs.setCurrentIndex(1)
        self.app.navigate("live")

    def change_table(self, index, refresh=True):
        self.kind = self.tabs.tabData(index)
        keys = TABLES[self.kind][1].split()
        if self.grid:
            self.panel.box.removeWidget(self.grid)
            self.grid.hide()
            self.grid.deleteLater()
        # ResultsTable scales these minima with the user's font and sizes whole rows above the pager.
        widths = {
            "number": 68, "timestamp": 162, "start": 162, "title": 224, "domain": 192, "basis": 224,
            "src_ip": 146, "dst_ip": 146, "client": 146, "server": 146, "device": 152,
            "src_mac": 152, "dst_mac": 152, "sender_mac": 152, "target_mac": 152,
        }
        self.grid = ResultsTable(
            [(key, HEADERS[key], widths.get(key, 98), 1) for key in keys],
            "Chưa có bản ghi phù hợp.", self.viewport(), color_by=None, local_search=False,
        )
        self.grid.table.setAccessibleDescription("Nhấp đúp vào một dòng để xem chi tiết và lọc gói liên quan.")
        self.grid.search.hide()
        self.grid.table.setSortingEnabled(False)
        header = self.grid.table.horizontalHeader()
        header.setToolTip("Dùng bộ lọc phía trên để sắp xếp toàn bộ dữ liệu.")
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.grid.table.doubleClicked.connect(lambda: self.inspect())
        self.panel.box.insertWidget(self.panel.box.count()-1, self.grid)
        self.grid.keep_pager_visible(self.content, self.next)
        self.response.setVisible(self.kind == "dns")
        self.filters.setVisible(self.kind == "events")
        self.more_filters.setVisible(self.filter_toggle.isChecked())
        grouped = self.kind in ("links", "devices")
        self.flow.setVisible(self.kind not in ("links", "devices", "arp"))
        self.flow.setEnabled(self.kind not in ("links", "devices", "arp"))
        if not self.flow.isEnabled():
            self.flow.clear()
        self.sort.clear()
        options = [("Dung lượng", "bytes"), ("Số gói", "packets")] if grouped else [("Thời gian", "timestamp")]
        if self.kind == "flows":
            options = [("Bắt đầu", "start"), ("Kết thúc", "end")]
            options.extend([("Dung lượng", "bytes"), ("Số gói", "packets"), ("Thời lượng", "duration")])
        elif self.kind == "dns":
            options.append(("Độ trễ (ms)", "response_ms"))
        elif self.kind == "predictions":
            options.append(("Điểm mô hình", "score"))
        elif self.kind == "packets":
            options.extend([("Số thứ tự", "number"), ("Độ dài (byte)", "length")])
        for title, key in options:
            self.sort.addItem(title, key)
        self.sort.setVisible(len(options) > 1)
        self.desc.setToolTip("Thứ tự theo thời gian hoặc trường luồng đã chọn")
        self.query.clear()
        if refresh:
            self.apply()

    def choose(self):
        self.job_id = self.jobs.currentData()
        self.reset()

    def toggle_search(self, opened):
        self.search_job.setVisible(opened)
        if opened:
            self.search_job.setFocus()
        elif self.search_job.text():
            # Clearing the search keeps the session the user already picked.
            self.search_job.clear()
            self.find()

    def choose_other(self):
        key = self.missing_choice.currentData()
        if key:
            with QSignalBlocker(self.jobs):
                self.jobs.setCurrentIndex(self.jobs.findData(key))
            self.choose()

    def report(self):
        if self.job_id and self.report_link.isEnabled():
            self.app.pages["reports"].select_job(self.job_id)
            self.app.navigate("reports")

    def analysis(self):
        if self.job_id and self.app.pages["analysis"].choose_job(self.job_id, resume=True) is not False:
            self.app.navigate("analysis")

    def find(self):
        self.job_query = self.search_job.text().strip()
        self.job_id = None
        with QSignalBlocker(self.jobs):
            self.jobs.setCurrentIndex(-1)
        self.reset()

    def open_session(self, key=None, tab="packets", **filters):
        self.job_id = key
        with QSignalBlocker(self.jobs):
            self.jobs.setCurrentIndex(self.jobs.findData(key) if key else -1)
        self.job_query = ""
        self.search_job.clear()
        with QSignalBlocker(self.tabs):
            self.tabs.setCurrentIndex(list(TABLES).index(tab))
        self.change_table(self.tabs.currentIndex(), refresh=False)
        self.reset(refresh=False)
        self.flow.setText(filters.get("flow_id") or "")
        self.ip.setText(filters.get("ip") or "")
        select_value(self.category, filters.get("category"))
        self.apply(refresh=False)
        self.verticalScrollBar().setValue(0)
        self.app.navigate(self.name)

    def reset(self, refresh=True):
        for field in (self.query, self.ip, self.flow, self.since, self.until):
            field.clear()
        for field in (self.sort, self.desc, self.category, self.severity, self.source, self.response):
            field.setCurrentIndex(0)
        self.apply(refresh)

    def apply(self, refresh=True):
        params = dict(q=self.query.text().strip(), ip=self.ip.text().strip(), flow_id=self.flow.text().strip(),
                      sort=self.sort.currentData(), desc=self.desc.currentData())
        if self.kind == "dns":
            params["response"] = self.response.currentData()
        if self.kind == "events":
            params.update(category=self.category.currentData(), source=self.source.currentData(),
                          severity=self.severity.currentData())
            try:
                for key, edit in (("since", self.since), ("until", self.until)):
                    if edit.text().strip():
                        params[key] = datetime.fromisoformat(edit.text().strip()).timestamp()
                if params.get("since", float("-inf")) > params.get("until", float("inf")):
                    raise ValueError
            except (ValueError, OverflowError, OSError):
                self.app.error(ValueError("Kiểm tra khoảng thời gian theo định dạng yyyy-mm-dd HH:mm:ss."))
                return
        self.params = params
        self.offset = 0
        self.version += 1
        self.grid.set([])
        self.clear_snapshot()
        self.info.setText("Đang tải…")
        if refresh:
            self.refresh()

    def clear_snapshot(self):
        self.updated_at = None
        self.session_title = ""
        self.empty_actions.hide()
        self.scope.setText("Đang đọc dữ liệu phiên…")
        self.jobs.setToolTip("")
        self.audit.hide()
        self.audit.clear()
        self.audit_toggle.hide()
        self.totals.hide()
        self.traffic_toggle.hide()
        self.overview.hide()
        self.traffic.show_data({}, self.kind == "dns")
        self.report_link.setEnabled(False)
        self.analysis_link.hide()
        self.previous.setEnabled(False)
        self.next.setEnabled(False)

    def turn(self, step):
        self.offset = max(0, self.offset + step * self.page_size)
        self.version += 1
        self.grid.set([])
        self.info.setText("Đang đọc trang…")
        self.previous.setEnabled(False)
        self.next.setEnabled(False)
        self.grid.table.scrollToTop()
        self.refresh()

    @property
    def page_size(self):
        return min(100, self.app.page_size)

    def refresh(self):
        version, key, query, kind = self.version, self.job_id, self.job_query, self.kind
        params = dict(self.params, limit=self.page_size, offset=self.offset)
        def fetch():
            api = self.app.api
            listing = api.get("/api/analysis/jobs", limit=200, session_list="true", network_only="true", q=query)
            jobs = listing["items"]
            best = next((j for j in jobs if j.get("analysis_mode") in ("network", "hybrid")), None)
            if not best:
                best = next((j for j in jobs if j.get("network_packets")), jobs[0] if jobs else {})
            current = key or best.get("id")
            if not current:
                return version, jobs, None, {}, {}
            url = "/api/jobs/" + current + "/network"
            try:
                if not any(j["id"] == current for j in jobs):
                    # The requested session may be older than the bounded recent list.
                    selected = api.get("/api/analysis/jobs/" + current)
                    if selected.get("id") != current:
                        raise ValueError("Mã phiên trả về không khớp.")
                    jobs = [selected, *jobs]
                snapshot = api.get(url)
                if snapshot.get("job_id") != current:
                    raise ValueError("Dữ liệu mạng thuộc phiên khác.")
                return version, jobs, current, snapshot, api.get(url + "/" + kind, **params)
            except ApiError as exc:
                if exc.status == 404:
                    return version, [j for j in jobs if j["id"] != current], current, {"missing": True}, {}
                raise

        def failed(exc):
            if version != self.version:
                self.refresh()
                return
            when = f"Dữ liệu cũ lúc {self.updated_at}. " if self.updated_at else ""
            self.scope.setText(f"{when}Không đọc được phiên. {exc}")
            self.info.setText("Thử lại bằng nút Làm mới.")
        self.request("snapshot", fetch, on_error=failed)

    def received(self, value):
        version, jobs, current, snapshot, rows = value
        if version != self.version:
            self.refresh()
            return
        self.job_id = current
        choices = [(j["id"], (j.get("name") or j["filename"]) + " · " + j["id"][:8]) for j in jobs]
        if current and not any(key == current for key, _ in choices):
            choices.insert(0, (current, "Phiên không còn lưu · " + current[:8]))
        if choices != getattr(self, "_choices", None) or self.jobs.currentData() != current:
            with QSignalBlocker(self.jobs):
                self.jobs.clear()
                for key, title in choices:
                    self.jobs.addItem(title, key)
                select_value(self.jobs, current)
            self._choices = choices
        if snapshot.get("missing") or not current:
            self.clear_snapshot()
            self.grid.set([])
            self.panel.hide()
            self.empty_actions.setVisible(not jobs)
            self.scope.setText(
                "Phiên này không còn lưu. Chọn phiên khác để xem dữ liệu." if current else
                "Không tìm thấy phiên phù hợp. Thử tên khác hoặc xóa nội dung tìm kiếm." if self.job_query else
                "Chưa có phiên lưu lượng. Chọn tệp PCAP hoặc PCAPNG để xem gói tin, luồng và DNS."
            )
            if current and jobs:
                self.missing_text.setText("Phiên đã chọn không còn dữ liệu. Các phiên dưới đây vẫn mở được.")
                with QSignalBlocker(self.missing_choice):
                    self.missing_choice.clear()
                    for item in jobs:
                        title = item.get("name") or item.get("filename") or item["id"]
                        self.missing_choice.addItem(f"{title} · {item['id'][:8]}", item["id"])
                    self.missing_choice.setCurrentIndex(0)
                self.missing.show()
            else:
                self.missing.hide()
            return
        self.missing.hide()
        self.empty_actions.hide()
        self.updated_at = datetime.now().strftime("%H:%M:%S")
        job = next(j for j in jobs if j["id"] == current)
        source = ORIGINS.get(job.get("mode"), "Chưa rõ nguồn")
        self.session_title = f"{source} · {job.get('name') or job.get('filename') or '—'} · {current}"
        self.jobs.setToolTip(escape(self.session_title))
        self.jobs.setAccessibleDescription(self.session_title)
        self.report_link.setEnabled(snapshot.get("status") == "complete")
        self.analysis_link.setVisible(self.report_link.isEnabled() and snapshot.get("mode") in ("hybrid", "wireless"))
        data = snapshot.get("summary") or {}
        self.panel.setVisible(bool(current))
        has_packets = bool(data.get("packets"))
        self.totals.setVisible(has_packets)
        self.traffic_toggle.setVisible(has_packets)
        self.overview.setVisible(has_packets and self.traffic_toggle.isChecked())
        audit = data.get("wireless") or {}
        available = bool(audit and audit.get("status") != "not_applicable")
        self.audit_toggle.setVisible(available)
        if self.audit_job != current:
            self.audit_job = current
            # Details stay closed so the packet table keeps the window height.
            self.audit_toggle.setChecked(False)
        self.audit.setVisible(available and self.audit_toggle.isChecked())
        audit_value = audit_text(audit)
        if self.audit.toPlainText() != audit_value:
            self.audit.setPlainText(audit_value)
        try:
            created = datetime.fromisoformat(job.get("created_at")).astimezone().strftime("%d/%m/%Y %H:%M:%S")
        except (TypeError, ValueError, OverflowError, OSError):
            created = "—"
        start, end = clock(data.get("start")), clock(data.get("end"))
        scope = (f"{source} · {current[:8]} · {MODES.get(snapshot.get('mode'), 'Chưa rõ phương pháp')} · "
                 f"{cell('status', snapshot.get('status'))} · "
                 f"Đã lưu {number((snapshot.get('retained') or {}).get('packets'))} / {number(data.get('packets'))} gói\n"
                 f"Giờ gói tại máy  {start} – {end}  ·  Tạo phiên {created}")
        if snapshot.get("status") != "complete":
            scope += "  ·  Dữ liệu tạm, phiên chưa hoàn tất."
        if not data.get("packets"):
            scope += "  ·  Chưa có thống kê gói trong phiên."
        if data.get("topology_limited") or data.get("cardinality_limited") or (data.get("dns") or {}).get("cardinality_limited"):
            scope += "  ·  Đã giới hạn thống kê địa chỉ."
        if snapshot.get("error"):
            scope += "\n" + snapshot["error"]["message"]
        self.scope.setText(wrap_long_words(scope))
        dns = self.kind == "dns"
        self.traffic.show_data(data, dns)
        self.totals.setText(summary_text(data, dns))
        self.stats.setText(totals(data, dns))
        self.grid.set([self.render(record) for record in rows["items"]])
        update_pager(self.previous, self.next, self.offset, self.page_size, rows["total"])
        extra = {
            "flows":"Hiển thị luồng đã đóng theo chiều gói đầu tiên.",
            "links":"Các cặp đầu cuối quan sát được, không suy ra liên kết vật lý.",
            "events":"Dấu hiệu cần kiểm tra. Mở chi tiết để đối chiếu bằng chứng và khuyến nghị.",
            "incidents":"Các sự kiện có liên hệ, chưa xác nhận tấn công.",
            "predictions":"Chỉ có kết quả khi mô hình mạng sẵn sàng và luồng đã đóng.",
        }.get(self.kind, "")
        if self.kind == "predictions":
            ai = data.get("ai") or {}
            extra = ai.get("message") or "Không có thông tin phiên bản AI mạng của phiên này."
            if ai.get("status") == "untrained":
                extra += " Có thể tra thống kê và quy tắc trong phiên nếu có dữ liệu."
        if dns and (data.get("dns") or {}).get("queries") == 0:
            extra = ("Phiên Wi-Fi chỉ có khung 802.11, không quan sát được truy vấn DNS."
                     if snapshot.get("mode") == "wireless" else "Không quan sát được truy vấn DNS trong phiên.")
        first = self.offset + 1 if rows["items"] else 0
        span = f"{number(first)}–{number(self.offset + len(rows['items']))} / " if rows["items"] else ""
        self.info.setText(f"{source} · {span}{number(rows['total'])} kết quả đã lưu" + ("  ·  " + extra if extra else ""))

    @staticmethod
    def render(record):
        row = dict(record, raw=record)
        for key in ("timestamp", "start", "end"):
            if row.get(key) is not None:
                row[key] = clock(row[key])
        if record.get("response") is not None:
            row["response"] = "Phản hồi" if row["response"] else "Truy vấn"
        if row.get("source") in SOURCES:
            row["source"] = SOURCES[row["source"]]
        for key, value in record.items():
            if key == "sources" and isinstance(value, list):
                row[key] = ", ".join(SOURCES.get(source, source) for source in value)
            elif isinstance(value, list):
                row[key] = ", ".join(map(str, value))
            elif isinstance(value, float) and key not in ("timestamp", "start", "end"):
                row[key] = f"{value:.6g}"
        return row

    def inspect(self):
        record = self.grid.current().get("raw")
        if not record:
            self.app.notify("Chọn một dòng để xem chi tiết.")
            return
        dialog = QDialog(self)
        dialog.setStyleSheet(self.window().styleSheet())
        dialog.setWindowTitle(str(record.get("title") or TABLES[self.kind][0]))
        box = QVBoxLayout(dialog)
        box.addWidget(plain(dialog.windowTitle(), "title"))
        box.addWidget(plain(wrap_long_words(self.session_title)))
        lines = []
        for key in ("condition", "threshold", "window", "confidence", "basis", "evidence",
                    "false_positives", "recommendation", "explanation"):
            if record.get(key) is not None:
                lines.extend([HEADERS[key], display(record[key]), ""])
        body = QPlainTextEdit()
        body.setReadOnly(True)
        shown = self.render(record)
        for key in TABLES[self.kind][1].split():
            if key not in ("basis", "title") and record.get(key) is not None:
                lines.append(f"{HEADERS[key]:<20}  {display(shown.get(key))}")
        body.setPlainText("\n".join(lines))
        box.addWidget(body, 1)
        raw = QPlainTextEdit()
        raw.setReadOnly(True)
        raw.setPlainText(display(record))
        box.addWidget(disclosure("Toàn bộ metadata", raw))
        box.addWidget(raw, 1)
        session = self.job_id
        def follow(tab, **filters):
            dialog.accept()
            self.open_session(session, tab, **filters)
        if record.get("flow_id"):
            links = row()
            for tab in ("packets", "flows", "events", "predictions"):
                if tab != self.kind:
                    links.addWidget(button(TABLES[tab][0], lambda t=tab: follow(t, flow_id=record["flow_id"])))
            box.addLayout(links)
        for key in ("src_ip", "dst_ip"):
            if record.get(key):
                box.addWidget(button("Xem gói của " + str(record[key]), lambda k=key: follow("packets", ip=record[k])))
        box.addWidget(button("Đóng", dialog.accept, variant="primary"), 0, Qt.AlignmentFlag.AlignRight)
        size_dialog(dialog, 780, 640)
        dialog.exec()
        dialog.deleteLater()
