"""Per-sample inspection in the existing native workspace."""
from html import escape
from PySide6.QtWidgets import QDialog, QVBoxLayout, QTabWidget, QWidget, QPlainTextEdit, QHeaderView
from .design import DataTable, combo, text, button
from .qt_base import row
from .presentation import CLASSES, CLASS_FULL, cell, sample_summary

LABELS = tuple(CLASSES)


def evaluation_html(job, colors):
    if job['status'] != 'complete':
        return 'Chỉ đánh giá phiên hoàn tất.'
    m = job['summary'].get('metrics')
    if not m:
        return 'Không có nhãn thật. Không tính Accuracy, Precision, Recall hay F1.'
    n = m['evaluated_rows']
    if not n:
        return 'Có nhãn nhưng không có dự đoán đủ dữ liệu để đối chiếu.'
    a = m['confusion_matrix_true_rows_predicted_columns']
    correct = sum(line[i] for i,line in enumerate(a))
    weighted = sum(c['support']*c['f1'] for c in m['per_class'])/n
    lines = [
        f"Toàn file · đánh giá {n}/{m['labeled_rows']} dòng có nhãn · gồm dự đoán điểm thấp",
        f"Accuracy {m['accuracy']:.2%}     Macro-F1 {m['macro_f1']:.2%}     Weighted-F1 {weighted:.2%}",
        f"Đúng {correct}    Sai {n-correct}    FP (Normal → tấn công) {sum(a[0][1:])}    FN (tấn công → Normal) {sum(r[0] for r in a[1:])}",
        f"Flooding → Normal   {a[1][0]} / {sum(a[1])} dòng Flooding. Xem bộ lọc trong Chi tiết kết quả.",
        f"Bộ lọc áp dụng cho {job['retained_rows']} dòng lưu. Nhãn từ file, chưa xác minh độc lập.",
    ]
    def table(headers, records, matrix=False):
        output = ['<table width="100%" cellspacing="2" cellpadding="5"><tr>']
        output.extend(f'<th bgcolor="{colors["selected"]}">{escape(name)}</th>' for name in headers)
        output.append('</tr>')
        for i, values in enumerate(records):
            output.append('<tr>')
            for j, value in enumerate(values):
                color = colors['text']
                if matrix and j and value:
                    color = colors['good' if i==j-1 else 'warn']
                output.append(f'<td align="center" style="color:{color}">{escape(str(value))}</td>')
            output.append('</tr>')
        return ''.join(output)+'</table>'
    classes = [k.title() for k in m['class_order']]
    confusion = table(['Thật / AI',*classes],
                      [[name,*line] for name,line in zip(classes,a)],True)
    scores = table(['Lớp','Số mẫu','Precision','Recall','F1'],
                   [[c['label'].title(),c['support'],*[f'{c[k]:.3f}' for k in ('precision','recall','f1')]]
                    for c in m['per_class']])
    return ('<br>'.join(escape(line) for line in lines) +
            '<p><b>Ma trận nhầm lẫn</b> · Hàng là nhãn thật, cột là dự đoán AI.</p>'+confusion+
            '<p><b>Chỉ số từng lớp</b> · Quy ước điểm 0 khi mẫu số bằng 0. Macro-F1 trung bình bốn lớp.</p>'+scores)


def label(index):
    return LABELS[index].title() if index is not None else '—'


def inspect(page, record):
    if not record:
        page.app.error(ValueError('Chọn một dòng để xem bằng chứng.'))
        return
    key = record['id']
    def show(data):
        dialog = SampleDialog(page, data)
        dialog.exec()
        dialog.deleteLater()
    page.request('inspect', lambda: page.app.api.get(f'/api/detections/{key}/explanation'),show)


class SampleDialog(QDialog):
    def __init__(self, parent, data):
        super().__init__(parent)
        self.colors = parent.app.colors
        r = data['detection']
        self.setWindowTitle(f"Dòng / khung {r['source_row']} · {cell('mode',r['mode'])} · {r['job_id'][:8]}")
        self.resize(940, 650)
        layout = QVBoxLayout(self)
        self.verdict = text(sample_summary(r), 'section', True)
        layout.addWidget(self.verdict)
        layout.addWidget(text(f"AI dự đoán   {label(r['class_id'])}     ·     Nhãn gốc   {label(r['expected_class_id'])}"
                              f"     ·     {cell('status',r['status'])}", 'muted', True))
        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)
        self.xai = data['explanation']
        overview = QWidget()
        intro = QVBoxLayout(overview)
        intro.setContentsMargins(20,20,20,20)
        intro.setSpacing(16)
        self.tabs.addTab(overview, 'Đọc nhanh')
        if self.xai:
            key = r['predicted_label']
            values = self.xai['classes'][key]['contributions']
            intro.addWidget(text('Điều gì ảnh hưởng nhiều nhất đến lựa chọn của AI?', 'section', True))
            for i in sorted(range(len(values)), key=lambda i: -abs(values[i]))[:3]:
                if not values[i]:
                    continue
                feature = self.xai['features'][i]
                observed = 'thiếu dữ liệu' if feature['value'] is None else f"giá trị {feature['value']:g}"
                effect = 'tăng' if values[i] > 0 else 'giảm'
                intro.addWidget(text(f"•  {feature['meaning']} ({observed}) làm {effect} điểm nhóm {CLASS_FULL[key]}.", None, True))
            intro.addWidget(text('Các yếu tố này giải thích cách AI tính điểm. Chúng chưa đủ để xác định nguyên nhân hay xác nhận tấn công.', 'muted', True))
        else:
            intro.addWidget(text(data['notice'], 'muted', True))
        intro.addWidget(text('Bạn nên kiểm tra gì tiếp theo?', 'section', True))
        intro.addWidget(text('Kiểm tra lại file nguồn vì dòng này thiếu thông tin để AI phân loại.' if r['class_id'] is None else
                             'Đối chiếu với các gói tin cùng thời điểm và nhật ký mạng. Mở Khung 802.11 để xem những trường còn lưu.', None, True))
        intro.addStretch()
        scores = '     '.join(f'{k.title()}  {v:.6f}' for k,v in (r['class_probabilities'] or {}).items())
        if self.xai:
            panel = QWidget()
            box = QVBoxLayout(panel)
            box.addWidget(text(f"{r['available_features']}/75 đặc trưng có dữ liệu     ·     {scores}", 'muted', True))
            self.category = combo([(k.title(), k) for k in LABELS])
            self.category.setCurrentIndex(self.category.findData(r['predicted_label']))
            self.top = combo([(f'Top {n}', n) for n in (5, 10, 20)])
            self.total = text('', 'muted', True)
            box.addLayout(row(self.category, self.top, self.total))
            self.chart = DataTable([('name','Mã'),('field','Trường AWID'),('meaning','Ý nghĩa'),
                                    ('value','Đầu vào'),('delta','Đóng góp'),('bar','−  Điểm thô  +')],height=295)
            head = self.chart.table.horizontalHeader()
            from .wireless import Bar
            self.chart.table.setItemDelegateForColumn(5,Bar(self.chart.table))
            head.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
            for i, width in enumerate((75,155,238,90,100,190)):
                self.chart.table.setColumnWidth(i,width)
            box.addWidget(self.chart)
            box.addWidget(text('Xếp theo độ lớn tuyệt đối. Trái làm giảm, phải làm tăng điểm thô. '
                               'Giá trị thiếu vẫn có thể ảnh hưởng qua nhánh mặc định của cây. '
                               'Đóng góp không phải phần trăm hay bằng chứng nguyên nhân tấn công.', 'muted', True))
            self.tabs.addTab(panel, 'Giải thích AI')
            self.category.currentIndexChanged.connect(self.render_class)
            self.top.currentIndexChanged.connect(self.render_class)
            self.render_class()
            missing = [f for f in self.xai['features'] if f['value'] is None]
            self.list_fields(missing, f'Thiếu ({len(missing)})')
            self.list_fields(self.xai['features'], '75 đầu vào')
        elif scores:
            intro.addWidget(text('Điểm phân loại của AI     ' + scores, 'muted', True))
        frame = QPlainTextEdit()
        frame.setReadOnly(True)
        from backend.app.core.frame_view import FIELDS
        observed = data['frame']
        if observed:
            links = {}
            for feature in (self.xai or {}).get('features', []):
                links.setdefault(feature['tshark'], []).append(feature['name'])
            lines = [f"{observed.get('type','Chưa rõ loại')} · — = không có dữ liệu"]
            for key in ('frame.number', *FIELDS, 'wlan.ssid.hex'):
                lines.append(f"{key}    {observed.get(key,'—')}    {'  '.join(links.get(key,[]))}")
            frame.setPlainText('\n'.join(lines))
        else:
            frame.setPlainText('Không còn thông tin gói tin để hiển thị. Hãy mở lại file nguồn và phân tích lại nếu có dữ liệu khung.')
        self.tabs.addTab(frame, 'Khung 802.11')
        layout.addWidget(button('Đóng', self.accept))

    def list_fields(self, items, title):
        table = DataTable([('name','Mã'),('field','AWID'),('tshark','TShark'),('meaning','Ý nghĩa'),('value','Giá trị')],
                          empty='Không có trường thiếu.', height=340)
        table.set(items)
        self.tabs.addTab(table, title)

    def render_class(self):
        selected = self.xai['classes'][self.category.currentData()]
        delta = selected['contributions']
        order = sorted(range(len(delta)), key=lambda i: -abs(delta[i]))[:self.top.currentData()]
        peak = max(map(abs,delta)) or 1
        rows = []
        for i in order:
            rows.append(dict(self.xai['features'][i], delta=f'{delta[i]:+.6f}', bar=delta[i]/peak))
        self.chart.set(rows)
        self.total.setText(f"Nền {selected['base']:.6f}   +   tổng 75 ({sum(delta):+.6f})   =   điểm thô {selected['raw']:.6f}")
