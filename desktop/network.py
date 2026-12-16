"""Native capture inspection. Queries, evidence and counts all come from the local API."""

import json
from datetime import datetime

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtWidgets import (
    QComboBox, QDialog, QGridLayout, QHeaderView, QLineEdit, QPlainTextEdit,
    QSizePolicy, QTabBar, QVBoxLayout, QWidget,
)

from .design import Card, Chart, DataTable, button, combo, text
from .presentation import number, cell
from .qt_base import Page, disclosure, page_buttons, row, select_value, size_dialog, update_pager

TABLES = {
    "packets": ("Gói tin", "number timestamp src_ip src_port dst_ip dst_port protocol length flags interface"),
    "flows": ("Luồng", "flow_id src_ip src_port dst_ip dst_port protocol packets bytes duration state"),
    "dns": ("DNS", "number timestamp response domain query_type client server rcode response_ms answers"),
    "arp": ("ARP", "number timestamp src_ip sender_mac dst_ip target_mac opcode gratuitous interface"),
    "devices": ("Thiết bị", "device interface vlan packets bytes protocols peers queries baseline_bps latest_bps"),
    "links": ("Liên kết", "src_ip dst_ip src_mac dst_mac protocol packets bytes interface vlan basis"),
    "events": ("Cảnh báo", "timestamp title category severity source src_ip dst_ip flow_id"),
    "incidents": ("Nhóm sự kiện", "timestamp title severity sources src_ip dst_ip basis"),
    "predictions": ("AI mạng", "flow_id label score src_ip dst_ip version"),
}
HEADERS = dict(
    number="Gói", timestamp="Thời gian thu", src_ip="IP nguồn", dst_ip="IP đích", src_port="Cổng nguồn",
    dst_port="Cổng đích", length="Byte", packets="Gói", bytes="Byte", protocol="Giao thức",
    interface="Thiết bị thu", flags="Cờ TCP", duration="Giây", state="Trạng thái", flow_id="Luồng",
    response="Chiều", domain="Tên miền", query_type="Loại", client="Máy trạm", server="Máy chủ",
    rcode="Phản hồi", response_ms="Độ trễ (ms)", answers="Địa chỉ trả về", opcode="Opcode",
    sender_mac="MAC gửi", target_mac="MAC đích", gratuitous="Tự thông báo", title="Dấu hiệu",
    category="Nhóm", severity="Ưu tiên", source="Nguồn", sources="Nguồn", basis="Cơ sở liên kết",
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
    return f"{n:.1%}" if n is not None else "—"


def summary_text(data, dns=False):
    d = data.get("dns") or {}
    if dns:
        return (
            f"{number(d.get('queries'))} truy vấn / {number(d.get('responses'))} phản hồi / "
            f"{number(d.get('matched'))} đã ghép / {number(d.get('unanswered'))} chưa có phản hồi\n"
            f"Trong số đã ghép có mã, thành công {ratio(d.get('success_rate'))}, lỗi {ratio(d.get('failure_rate'))}. "
            f"mDNS có {number(d.get('mdns_queries'))} truy vấn và {number(d.get('mdns_responses'))} phản hồi."
        )
    alerts = data.get("alerts") or {}
    return (
        f"{number(data.get('packets'))} gói / {number(data.get('bytes'))} byte / "
        f"{number(data.get('devices'))} thiết bị gửi / {number(data.get('macs'))} MAC / {number(data.get('flows'))} luồng / {number(d.get('queries'))} truy vấn DNS\n"
        "Cảnh báo theo nhóm    " + "    ".join(f"{key}  {number(alerts.get(key, 0))}" for key in GROUPS)
    )


def totals(data):
    def fmt(k):
        n = data.get(k)
        return f"{n:,.2f}" if n is not None else "—"
    return (
        f"{fmt('packets_per_second')} gói/s    {fmt('bytes_per_second')} byte/s    {fmt('bits_per_second')} bit/s\n"
        f"Trung bình {fmt('average_length')} byte/gói    {number(data.get('source_ips'))} IP nguồn    "
        f"{number(data.get('destination_ips'))} IP đích"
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
        self.caption.setText(f"{title} theo khoảng {number(data.get('bin_seconds'))} giây")
        points = data.get("timeline") or []
        self.chart.set([p.get(key, 0) for p in points], [clock(p.get("timestamp")).split()[-1] for p in points])
        self.rank()

    def rank(self):
        d = self.data.get("dns") or {}
        key = self.select.currentData()
        values = self.data.get(key) or d.get(key) or {}
        if key == "outcomes" and d:
            values = {"Thành công": d.get("success", 0), "Thất bại": d.get("failure", 0)}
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
        super().__init__(app, "network", "Phân tích mạng", "Gói tin, luồng, DNS và cảnh báo theo từng phiên.")
        self.job_id, self.version, self.offset, self.params, self.job_query = None, 0, 0, {}, ""
        self.search_job = edit("Tên phiên hoặc file")
        self.jobs = constrained(combo([]))
        self.jobs.setAccessibleName("Phiên phân tích")
        self.jobs.currentIndexChanged.connect(self.choose)
        self.search_job.returnPressed.connect(self.find)
        self.box.addLayout(row(self.search_job, button("Tìm phiên", self.find), self.jobs))
        self.scope = plain("Đang tải phiên…")
        self.box.addWidget(self.scope)
        self.overview = Card()
        self.totals = plain("", None)
        self.traffic = Traffic()
        self.stats = plain()
        for widget in [self.totals, self.traffic, self.stats]:
            self.overview.box.addWidget(widget)
        self.box.addWidget(self.overview)
        self.overview.hide()
        self.audit = QPlainTextEdit()
        self.audit.setReadOnly(True)
        self.audit.setMinimumHeight(140)
        self.audit.setMaximumHeight(230)
        self.audit.setAccessibleName("Đánh giá bảo mật Wi-Fi")
        self.audit.hide()
        self.audit_toggle = disclosure("Bảo mật Wi-Fi và phạm vi giải mã", self.audit)
        self.audit_toggle.hide()
        self.audit_job = None
        self.box.addWidget(self.audit_toggle)
        self.box.addWidget(self.audit)
        self.panel = Card()
        self.box.addWidget(self.panel)
        self.tabs = QTabBar()
        self.tabs.setObjectName("networkTabs")
        self.tabs.setUsesScrollButtons(True)
        self.tabs.setExpanding(False)
        for kind, (title, _) in TABLES.items():
            self.tabs.setTabData(self.tabs.addTab(title), kind)
        self.panel.box.addWidget(self.tabs)
        self.query, self.ip, self.flow = edit("Tìm trong toàn phiên"), edit("Địa chỉ IP", 64), edit("Mã luồng", 64)
        self.response = combo([("Hỏi và đáp", None), ("Truy vấn", "false"), ("Phản hồi", "true")])
        self.panel.box.addLayout(row(self.query, self.ip, self.flow, self.response))
        self.filters = QWidget()
        filters = QVBoxLayout(self.filters)
        filters.setContentsMargins(0, 0, 0, 0)
        self.category = combo([("Mọi nhóm", None)] + [(k,k) for k in GROUPS])
        self.source = combo([("Mọi nguồn", None)] + [(v,k) for k,v in SOURCES.items()])
        self.severity = combo([("Mọi mức độ", None), ("Cao", "high"), ("Trung bình", "medium"), ("Thấp", "low")])
        self.since, self.until = edit("Từ giờ máy (yyyy-mm-dd HH:mm:ss)"), edit("Đến giờ máy (yyyy-mm-dd HH:mm:ss)")
        filters.addLayout(row(self.category, self.source, self.severity))
        filters.addLayout(row(self.since, self.until))
        self.panel.box.addWidget(self.filters)
        self.sort = combo([("Thời gian", "timestamp"), ("Dung lượng", "bytes"), ("Số gói", "packets"), ("Thời lượng", "duration")])
        self.desc = combo([("Tăng dần", "false"), ("Giảm dần", "true")])
        self.panel.box.addLayout(row(self.sort, self.desc, button("Áp dụng", self.apply, "filter", "primary"),
                                     button("Đặt lại", self.reset)))
        self.info = plain()
        self.panel.box.addWidget(self.info)
        self.grid = None
        self.footer = row(button("Chi tiết", self.inspect, "info"))
        self.footer.addStretch()
        self.previous, self.next = page_buttons(self.footer, self.turn)
        self.panel.box.addLayout(self.footer)
        for field in (self.query, self.ip, self.flow, self.since, self.until):
            field.returnPressed.connect(self.apply)
        self.tabs.currentChanged.connect(self.change_table)
        self.change_table(0, refresh=False)
        self.finish()

    def change_table(self, index, refresh=True):
        self.kind = self.tabs.tabData(index)
        keys = TABLES[self.kind][1].split()
        if self.grid:
            self.panel.box.removeWidget(self.grid)
            self.grid.hide()
            self.grid.deleteLater()
        self.grid = DataTable([(k, HEADERS[k]) for k in keys], "Chưa có bản ghi phù hợp.", height=340)
        self.grid.search.hide()
        self.grid.table.setSortingEnabled(False)
        header = self.grid.table.horizontalHeader()
        header.setToolTip("Dùng bộ lọc phía trên để sắp xếp toàn bộ dữ liệu.")
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        for i, key in enumerate(keys):
            self.grid.table.setColumnWidth(i, 240 if key in ("title", "domain", "basis") else
                                           172 if key in ("src_ip","dst_ip","client","server","timestamp","device","src_mac","dst_mac") else 128)
        self.grid.table.doubleClicked.connect(lambda: self.inspect())
        self.panel.box.insertWidget(self.panel.box.count()-1, self.grid)
        self.response.setVisible(self.kind == "dns")
        self.filters.setVisible(self.kind == "events")
        grouped = self.kind in ("links", "devices")
        self.sort.clear()
        options = [("Dung lượng", "bytes"), ("Số gói", "packets")] if grouped else [("Thời gian", "timestamp")]
        if self.kind == "flows":
            options.extend([("Dung lượng", "bytes"), ("Số gói", "packets"), ("Thời lượng", "duration")])
        for title, key in options:
            self.sort.addItem(title, key)
        self.sort.setVisible(self.kind == "flows" or grouped)
        self.desc.setToolTip("Thứ tự theo thời gian hoặc trường luồng đã chọn")
        self.query.clear()
        if refresh:
            self.apply()

    def choose(self):
        self.job_id = self.jobs.currentData()
        self.reset()

    def find(self):
        self.job_query = self.search_job.text().strip()
        self.job_id = None
        self.reset()

    def open_session(self, key=None, tab="packets", **filters):
        self.job_id = key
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
        self.info.setText("Đang tải…")
        if refresh:
            self.refresh()

    def turn(self, step):
        self.offset = max(0, self.offset + step * self.page_size)
        self.version += 1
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
            listing = api.get("/api/analysis/jobs", limit=200, session_list="true", q=query)
            jobs = listing["items"]
            best = next((j for j in jobs if j.get("analysis_mode") in ("network", "hybrid")), None)
            if not best:
                best = next((j for j in jobs if j.get("network_packets")), jobs[0] if jobs else {})
            current = key if key and (any(j["id"] == key for j in jobs) or listing["total"] > len(jobs)) else best.get("id")
            if not current:
                return version, jobs, None, {}, {}
            url = "/api/jobs/" + current + "/network"
            return version, jobs, current, api.get(url), api.get(url + "/" + kind, **params)
        self.request("snapshot", fetch)

    def received(self, value):
        version, jobs, current, snapshot, rows = value
        if version != self.version:
            self.refresh()
            return
        self.job_id = current
        choices = [(j["id"], (j.get("name") or j["filename"]) + " / " + j["id"][:8]) for j in jobs]
        if current and not any(key == current for key, _ in choices):
            choices.insert(0, (current, current))
        if choices != getattr(self, "_choices", None) or self.jobs.currentData() != current:
            with QSignalBlocker(self.jobs):
                self.jobs.clear()
                for key, title in choices:
                    self.jobs.addItem(title, key)
                select_value(self.jobs, current)
            self._choices = choices
        data = snapshot.get("summary") or {}
        self.panel.setVisible(bool(current))
        self.overview.setVisible(bool(data.get("packets")))
        audit = data.get("wireless") or {}
        available = bool(audit and audit.get("status") != "not_applicable")
        self.audit_toggle.setVisible(available)
        if self.audit_job != current:
            self.audit_job = current
            self.audit_toggle.setChecked(bool(available and (
                (audit.get("scope") or {}).get("device") or snapshot.get("mode") == "wireless"
            )))
        self.audit.setVisible(available and self.audit_toggle.isChecked())
        audit_value = audit_text(audit)
        if self.audit.toPlainText() != audit_value:
            self.audit.setPlainText(audit_value)
        if not current:
            self.scope.setText("Chưa có phiên phù hợp. Chọn Phân tích file để mở PCAP hoặc PCAPNG.")
            return
        scope = MODES.get(snapshot.get("mode"), "Chưa rõ") + " / " + cell("status", snapshot.get("status"))
        if snapshot.get("status") != "complete":
            scope += " / Dữ liệu tạm, phiên chưa hoàn tất."
        if not data.get("packets"):
            scope += " / Chưa có dữ liệu IP. Kiểm tra lớp liên kết hoặc trạng thái mã hóa."
        if data.get("topology_limited") or data.get("cardinality_limited") or (data.get("dns") or {}).get("cardinality_limited"):
            scope += " / Đã giới hạn thống kê địa chỉ."
        if snapshot.get("error"):
            scope += " / " + snapshot["error"]["message"]
        if self.kind == "predictions" and data.get("ai"):
            scope += " / " + data["ai"]["message"]
        self.scope.setText(scope)
        dns = self.kind == "dns"
        self.traffic.show_data(data, dns)
        self.totals.setText(summary_text(data, dns))
        self.stats.setText("DoH và DoT có thể không hiển thị truy vấn." if dns else totals(data))
        self.grid.set([self.render(record) for record in rows["items"]])
        update_pager(self.previous, self.next, self.offset, self.page_size, rows["total"])
        extra = {
            "flows":"Hiển thị luồng đã đóng theo chiều gói đầu tiên.",
            "links":"Các cặp đầu cuối quan sát được, không suy ra liên kết vật lý.",
            "events":"Dấu hiệu cần kiểm tra. Mở chi tiết để đối chiếu bằng chứng và khuyến nghị.",
            "incidents":"Các sự kiện có liên hệ, chưa xác nhận tấn công.",
            "predictions":"Chỉ có kết quả khi mô hình mạng sẵn sàng và luồng đã đóng.",
        }.get(self.kind, "Nhấp đúp một dòng để mở chi tiết và lọc gói liên quan.")
        self.info.setText(f"{number(rows['total'])} kết quả trong dữ liệu giữ lại. {extra}")

    @staticmethod
    def render(record):
        row = dict(record, raw=record)
        if row.get("timestamp") is not None:
            row["timestamp"] = clock(row["timestamp"])
        if "response" in record:
            row["response"] = "Phản hồi" if row["response"] else "Truy vấn"
        if row.get("source") in SOURCES:
            row["source"] = SOURCES[row["source"]]
        for key, value in record.items():
            if isinstance(value, list):
                row[key] = ", ".join(map(str, value))
            elif isinstance(value, float) and key != "timestamp":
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
