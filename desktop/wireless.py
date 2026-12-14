"""Passive evidence viewer. All HTTP work runs on the existing desktop worker."""
from PySide6.QtCore import Qt, QRectF
from PySide6.QtGui import QColor
from shiboken6 import isValid
from PySide6.QtWidgets import (QDialog, QVBoxLayout, QLineEdit, QHeaderView, QStyledItemDelegate,
                               QTabWidget, QWidget, QFormLayout, QPlainTextEdit)
from .design import DataTable, text, combo, button, DARK
from .qt_base import row, confirm
from .inspection import inspect
from backend.app.core.wireless import ENABLE_AP_REVIEW


class Bar(QStyledItemDelegate):
    """Zero-centered when signed. Values in the previous column keep their units."""
    def paint(self, painter, option, index):
        fraction = index.data(Qt.ItemDataRole.UserRole)
        if not isinstance(fraction,(float,int)):
            return
        palette = getattr(self.parent().window(),'colors',DARK)
        rect = option.rect.adjusted(7,10,-7,-10)
        zero = rect.center().x()
        end = zero + rect.width()*.5*fraction
        painter.save()
        painter.setPen(QColor(palette['muted']))
        painter.drawLine(zero,rect.top(),zero,rect.bottom())
        painter.fillRect(QRectF(min(zero,end),rect.y(),abs(end-zero),rect.height()),
                         QColor(palette['accent' if fraction>=0 else 'warn']))
        painter.restore()


COLUMNS = {
    'frames':[('source_row','Dòng / khung'),('category_name','Loại'),('subtype','Subtype'),
              ('time','UTC'),('source','Nguồn'),('bssid','BSSID'),('ssid','SSID'),('channel','Kênh'),
              ('rssi','RSSI dBm'),('predicted_label','AI')],
    'aps':[('ssid','SSID'),('bssid','BSSID'),('channel','Kênh'),('frequency','MHz'),('rssi','dBm gần nhất'),
           ('security','Bảo mật công bố'),('count','Khung công bố'),('bss_count','Khung BSSID'),('bss_abnormal','Bất thường / BSSID'),
           ('first','Đầu · UTC'),('last','Cuối · UTC')],
    'devices':[('mac','MAC quan sát'),('count','Số khung'),('abnormal','AI bất thường'),
               ('first','Đầu · UTC'),('last','Cuối · UTC')],
    'rules':[('id','ID'),('severity','Ưu tiên'),('reason','Quy tắc'),('bssid','BSSID'),('count','Khung'),
             ('first','Đầu · UTC'),('verification','Xác minh')],
}
CHARTS = [('Loại khung · số khung','types'),('Kênh · số khung','channels'),
          ('RSSI trung bình · dBm theo giây UTC','rssi'),('Lưu lượng · khung / giây UTC','frames'),
          ('Nhãn AI · số mẫu','labels'),('Cảnh báo AI · số tạo / giây UTC','alerts')]


def readable(table):
    header = table.table.horizontalHeader()
    header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    for i,(key,_) in enumerate(table.model.columns):
        table.table.setColumnWidth(i,245 if key in ('first','last','time','reason','security') else
                                   160 if key in ('ssid','mac','source','bssid','id') else 118)


class WirelessDialog(QDialog):
    def __init__(self, page, job):
        super().__init__(page)
        self.page, self.job = page, job
        self.colors = page.app.colors
        self.offset = 0
        self.profiles = []
        self.setWindowTitle('Wi-Fi · '+job['filename']+' · '+job['mode'].upper())
        self.resize(970,705)
        layout = QVBoxLayout(self)
        self.state = text('Đang đọc bằng chứng…','section',True)
        layout.addWidget(self.state)
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)
        browse = QWidget()
        self.tabs.addTab(browse,'Khung và thiết bị')
        box = QVBoxLayout(browse)
        sections = [('Khung 802.11','frames'),('Điểm truy cập','aps'),('Địa chỉ thiết bị','devices')]
        if ENABLE_AP_REVIEW:
            sections.append(('Cảnh báo quy tắc','rules'))
        self.section = combo(sections)
        self.kind = combo([('Mọi loại',None)]+[(k,k) for k in ('Management','Control','Data')])
        self.query = QLineEdit()
        self.query.setMaxLength(96)
        self.query.setPlaceholderText('Tìm toàn bộ khung theo trường, giá trị, MAC…')
        self.query.returnPressed.connect(self.refresh)
        box.addLayout(row(self.section,self.kind,self.query,button('Xem',self.refresh,'filter')))
        self.tables = {}
        for _, key in sections:
            table = DataTable(COLUMNS[key],empty='Không có dữ liệu phù hợp trong phần đã lưu.',height=220)
            readable(table)
            box.addWidget(table)
            self.tables[key] = table
            table.setVisible(key=='frames')
        self.tables['frames'].table.doubleClicked.connect(self.open_frame)
        if ENABLE_AP_REVIEW:
            self.tables['rules'].selected.connect(self.rule_detail)
            self.detail = QPlainTextEdit()
            self.detail.setReadOnly(True)
            self.detail.setMaximumHeight(116)
            self.detail.hide()
            box.addWidget(self.detail)
        self.prev = button('Trước',lambda:self.load(self.offset-100))
        self.next = button('Sau',lambda:self.load(self.offset+100))
        self.open_button = button('Mở khung và XAI',self.open_frame,'model')
        self.paging = text()
        box.addLayout(row(self.prev,self.paging,self.next,self.open_button))
        box.addWidget(text('AP được nhóm theo cấu hình Beacon/Probe Response có ESS. Dòng cùng BSSID dùng chung tổng BSSID. MAC quan sát không cho biết số máy kết nối. '
                           'Dấu — biểu thị thiếu trường. Kênh ưu tiên DS, sau đó kênh vô tuyến.','muted',True))
        graphs = QWidget()
        chart_box = QVBoxLayout(graphs)
        self.chart_kind = combo(CHARTS)
        chart_box.addWidget(self.chart_kind)
        self.plot = DataTable([('bucket','Nhóm / thời gian UTC'),('amount','Giá trị'),('bar','−     0     +')],
                              empty='Không có số đo cho biểu đồ này.',height=310)
        self.plot.table.setItemDelegateForColumn(2,Bar(self.plot.table))
        chart_box.addWidget(self.plot)
        chart_box.addWidget(text('Tối đa 120 giây có quan sát, không điền khoảng trống. Cảnh báo AI tính theo giờ tạo của phiên. '
                                 'Các biểu đồ khác dùng khung có metadata trong bộ nhớ, không theo bộ lọc bảng.','muted',True))
        self.charts = {}
        self.chart_kind.currentIndexChanged.connect(self.render_chart)
        self.tabs.addTab(graphs,'Biểu đồ')
        if ENABLE_AP_REVIEW:
            self.build_inventory()
            self.page.request('inventory',lambda:page.app.api.get('/api/wireless/approved'),self.loaded_profiles)
        layout.addWidget(button('Đóng',self.accept))
        self.section.currentIndexChanged.connect(self.refresh)
        self.refresh()

    def refresh(self):
        key = self.section.currentData()
        for name, table in self.tables.items():
            table.setVisible(name==key)
        if ENABLE_AP_REVIEW:
            self.detail.setVisible(key=='rules')
            self.detail.clear()
        for widget in (self.query,self.kind,self.open_button):
            widget.setVisible(key=='frames')
        self.load(0)

    def load(self, offset):
        key = self.section.currentData()
        args = dict(section=key,offset=max(0,offset))
        if key=='frames':
            args.update(kind=self.kind.currentData(),q=self.query.text())
        self.wanted = args
        self.state.setText('Đang tổng hợp bằng chứng…')
        self.prev.setEnabled(False)
        self.next.setEnabled(False)
        self.tables[key].set([])
        def failed(exc):
            if isValid(self):
                self.state.setText(str(exc))
        def received(data):
            if not isValid(self):
                return
            if self.wanted!=args:
                self.load(self.wanted['offset'])
                return
            self.offset = data['offset']
            self.state.setText(f"{data['observed']} / {self.job['summary']['samples']} mẫu có thông tin khung · "
                               f"{data['ap_count']} cấu hình điểm phát · {data['device_count']} địa chỉ MAC" if data['observed']
                               else 'Không có thông tin khung trong bộ nhớ. Hãy thử phân tích lại bản ghi gốc.')
            self.tables[key].set(data['items'])
            end = self.offset+len(data['items'])
            self.paging.setText(f"{self.offset+1 if data['items'] else 0}–{end} / {data['total']}")
            self.prev.setEnabled(self.offset>0)
            self.next.setEnabled(end<data['total'])
            self.charts = data['charts']
            self.render_chart()
        self.page.app.work('wireless-'+str(id(self)),lambda:self.page.app.api.get(
            '/api/analysis/jobs/'+self.job['id']+'/wireless',**args),received,failed)

    def render_chart(self):
        series = self.charts.get(self.chart_kind.currentData(),{})
        peak = max(map(abs,series.values()),default=1) or 1
        self.plot.set([dict(bucket=k,amount=round(v,3),bar=v/peak) for k,v in series.items()])

    def open_frame(self):
        inspect(self.page,self.tables['frames'].current())

    def rule_detail(self, r):
        obs = r['evidence']
        self.detail.setPlainText(f"{r['origin']} · {r['rule']} · {r['reason']} · dự kiến {r['expected']}\n"
            f"Khung/dòng {r['source_row']} · {obs['ssid']} · {obs['bssid']} · kênh {obs['channel'] or '—'} · "
            f"{obs['security'] or '—'} · {r['first'] or 'thiếu thời gian'} → {r['last'] or '—'}\n{r['recommendation']}")

    def build_inventory(self):
        panel = QWidget()
        self.tabs.addTab(panel,'AP đã duyệt')
        box = QVBoxLayout(panel)
        self.inventory = DataTable([('ssid','SSID'),('bssid','BSSID'),('channels','Kênh'),
                                    ('security','Bảo mật'),('description','Mô tả')],height=150)
        box.addWidget(self.inventory)
        self.inventory.selected.connect(self.edit)
        form = QFormLayout()
        self.fields = {}
        for key, name, hint in [('ssid','SSID','Giữ nguyên hoa, thường và dấu cách'),
                               ('bssid','BSSID','Địa chỉ MAC có dấu hai chấm'),
                               ('channels','Kênh cho phép','Tùy chọn, phân tách bằng dấu phẩy'),
                               ('security','Bảo mật dự kiến','Ví dụ Privacy=1 RSN=1 AKM=2 MFPR=1'),
                               ('description','Mô tả','Vị trí hoặc mã tài sản')]:
            entry = QLineEdit()
            entry.setPlaceholderText(hint)
            self.fields[key] = entry
            form.addRow(name,entry)
        box.addLayout(form)
        box.addWidget(text('Đối chiếu các trường được công bố. AKM 2 là PSK, 8 là SAE trong RSN chuẩn. '
                           'MFPC và MFPR là khả năng và yêu cầu PMF. Nhiều giá trị dùng dấu phẩy. '
                           'Thiếu trường không kích hoạt quy tắc. Danh sách dùng chung cho các phiên trên máy.','muted',True))
        self.save = button('Lưu theo SSID và BSSID',self.store_profile,'check','primary')
        self.remove = button('Xóa mục đã chọn',self.remove_profile,'trash','danger')
        self.save.setEnabled(False)
        self.remove.setEnabled(False)
        box.addLayout(row(button('Nhập mới',lambda:self.edit({})),self.save,self.remove))

    def edit(self, item):
        for k, entry in self.fields.items():
            value = item.get(k,'')
            entry.setText(','.join(map(str,value)) if isinstance(value,list) else value)

    def loaded_profiles(self, data):
        if not isValid(self):
            return
        self.profiles = data['items']
        self.inventory.set(self.profiles)
        self.save.setEnabled(True)
        self.remove.setEnabled(True)

    def store_profile(self):
        data = {k:v.text() for k,v in self.fields.items()}
        data['bssid'] = data['bssid'].lower()
        try:
            data['channels'] = [int(x) for x in data['channels'].split(',') if x.strip()]
        except ValueError:
            self.state.setText('Kênh phải là số nguyên.')
            return
        others = [p for p in self.profiles if (p['ssid'],p['bssid'])!=(data['ssid'],data['bssid'])]
        self.persist(others+[data])

    def remove_profile(self):
        current = self.inventory.current()
        if current and confirm(self,'Xóa mục AP','Xóa hồ sơ AP đã chọn khỏi danh sách duyệt?',True):
            self.persist([p for p in self.profiles if p!=current])

    def persist(self,items):
        def saved(data):
            if not isValid(self):
                return
            self.loaded_profiles(data)
            self.refresh()
        self.page.app.work('save-aps',lambda:self.page.app.api.request('PUT','/api/wireless/approved',
                           {'items':items}),saved,lambda exc:self.state.setText(str(exc)) if isValid(self) else None)
