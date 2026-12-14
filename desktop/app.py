"""Native Tk SOC interface. Every result comes from the existing local services."""

import json
import logging
from pathlib import Path
import threading
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, font as tkfont

from .api import LocalClient, Worker, EventWatcher
from .runtime import LocalRuntime, configure_display
from .components import AnalysisResult, MetricCards
from .presentation import present_analysis, AnalysisPresentation, cell, number, STATUSES, MODES

ROOT = Path(__file__).resolve().parents[1]
DARK = dict(bg='#111827', panel='#1d293b', field='#263449', text='#f1f5fc',
            muted='#b9c9df', accent='#88bdff', line='#405574', bad='#ffadb7', warn='#ffd28a',
            good='#9ae5c3', selected='#1d3b62', on_accent='#ffffff', primary='#235cbb')
LIGHT = dict(bg='#f3f6fb', panel='#ffffff', field='#eef3fa', text='#172b46',
             muted='#4d6079', accent='#2456b5', line='#c8d4e4', bad='#a5223c', warn='#815200',
             good='#116345', selected='#dce9ff', on_accent='#ffffff', primary='#2456b5')


def show(value):
    if value is None:
        return '—'
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, indent=2)
    return str(value)


def size(value):
    return '—' if value is None else f'{value / 1048576:.2f} MiB'


def dig(row, path):
    value = row
    for key in path.split('.'):
        value = value.get(key) if isinstance(value, dict) else None
    return value


def label(parent, text='', *, role='text', **kwargs):
    widget = tk.Label(parent, text=text, anchor='w', font=('Segoe UI', 12), **kwargs)
    widget.tone = role
    return widget


class Table(ttk.Frame):
    def __init__(self, parent, columns, *, height=9):
        super().__init__(parent)
        self.columns, self.rows, self.signature = columns, {}, None
        self.tree = ttk.Treeview(self, columns=[c[0] for c in columns], show='headings', height=height)
        for name, title, width in columns:
            self.tree.heading(name, text=title)
            self.tree.column(name, width=width, minwidth=70, stretch=True)
        vertical = ttk.Scrollbar(self, orient='vertical', command=self.tree.yview)
        horizontal = ttk.Scrollbar(self, orient='horizontal', command=self.tree.xview)
        self.tree.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.tree.grid(row=0, column=0, sticky='nsew')
        vertical.grid(row=0, column=1, sticky='ns')
        horizontal.grid(row=1, column=0, sticky='ew')
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

    def update_rows(self, rows):
        signature = json.dumps(rows, sort_keys=True, ensure_ascii=False, default=str)
        if signature == self.signature:
            return
        selected = self.selected()
        old = str(selected.get('id')) if selected else None
        self.signature = signature
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        for index, row in enumerate(rows[:200]):
            key = 'r' + str(index)
            self.rows[key] = row
            tone = 'bad' if row.get('status') == 'failed' else 'warn' if row.get('predicted_label') in ('flooding', 'impersonation', 'injection') or row.get('status') in ('low_confidence', 'insufficient_data') else 'even' if index % 2 == 0 else 'odd'
            self.tree.insert('', 'end', iid=key, values=[cell(c[0], dig(row, c[0])) for c in self.columns], tags=(tone,))
            if old is not None and str(row.get('id')) == old:
                self.tree.selection_set(key)

    def selected(self):
        selection = self.tree.selection()
        return self.rows.get(selection[0]) if selection else None


class Readout(tk.Text):
    def __init__(self, parent, height=6):
        super().__init__(parent, height=height, wrap='word', relief='flat', padx=12, pady=10,
                         font=('Segoe UI', 12), state='disabled')
        self.content = None

    def set(self, value):
        value = show(value)[:18000]
        if value != self.content:
            self.configure(state='normal')
            self.delete('1.0', 'end')
            self.insert('1.0', value)
            self.configure(state='disabled')
            self.content = value


class Page(ttk.Frame):
    title = ''
    description = ''

    def __init__(self, app, name):
        super().__init__(app.stack)
        self.app, self.name = app, name
        self.canvas = tk.Canvas(self, highlightthickness=0)
        scroll = ttk.Scrollbar(self, orient='vertical', command=self.canvas.yview)
        self.body = ttk.Frame(self.canvas, padding=20)
        self.window_id = self.canvas.create_window(0, 0, anchor='nw', window=self.body)
        self.canvas.configure(yscrollcommand=scroll.set)
        self.canvas.pack(side='left', fill='both', expand=True)
        scroll.pack(side='right', fill='y')
        self.body.bind('<Configure>', lambda event: self.canvas.configure(scrollregion=self.canvas.bbox('all')))
        self.canvas.bind('<Configure>', self.resize)
        self.heading(self.title)
        self.note(self.description)

    def resize(self, event):
        self.canvas.itemconfigure(self.window_id, width=event.width)
        def wrap(widget):
            if isinstance(widget, tk.Label) and int(widget.cget('wraplength')):
                widget.configure(wraplength=max(240, event.width - 72))
            for child in widget.winfo_children():
                wrap(child)
        wrap(self.body)

    def heading(self, text):
        value = label(self.body, text)
        value.configure(font=('Segoe UI Semibold', 25))
        value.pack(fill='x', pady=(0, 7))
        return value

    def note(self, text):
        value = label(self.body, text, role='muted', wraplength=950, justify='left')
        value.pack(fill='x', pady=(0, 14))
        return value

    def section(self, title):
        group = ttk.LabelFrame(self.body, text=title, padding=14)
        group.surface = 'panel'
        group.pack(fill='x', pady=(0, 14))
        return group

    def buttons(self, parent, items):
        row = ttk.Frame(parent, style='TFrame' if parent is self.body else 'Card.TFrame')
        row.pack(fill='x', pady=8)
        result = []
        for text, action in items:
            button = ttk.Button(row, text=text, command=action)
            result.append(button)
        def arrange(event=None):
            width = max(row.winfo_width(), 200)
            signature = (width, tuple(button.winfo_reqwidth() for button in result))
            if signature == getattr(row, 'button_layout', None):
                return
            row.button_layout = signature
            x, y, column = 0, 0, 0
            for button in result:
                needed = button.winfo_reqwidth() + 8
                if x and x + needed > width:
                    x, y, column = 0, y + 1, 0
                button.grid(row=y, column=column, sticky='w', padx=(0, 8), pady=4)
                x, column = x + needed, column + 1
        row.bind('<Configure>', arrange)
        row.after_idle(arrange)
        return result

    def field(self, parent, title, value='', options=None):
        box = ttk.Frame(parent, style='Card.TFrame')
        box.pack(fill='x', pady=4)
        ttk.Label(box, text=title, style='Card.TLabel').pack(side='left', padx=(0, 12))
        variable = tk.StringVar(value=value)
        control = ttk.Combobox(box, textvariable=variable, values=options, state='readonly') if options else ttk.Entry(box, textvariable=variable)
        control.pack(side='right', fill='x', expand=True)
        return variable, control

    def request(self, key, function, success=None, on_error=None):
        return self.app.work(self.name + ':' + key, function, success or self.received, on_error=on_error)

    def refresh(self):
        pass

    def received(self, data):
        pass


class Dashboard(Page):
    title = 'Tổng quan Wi-Fi'
    description = 'Xem kết quả đã lưu hoặc bắt đầu phân tích một file. Thu trực tiếp và phát lại có nguồn riêng.'

    def __init__(self, app, name):
        super().__init__(app, name)
        start = self.section('Bạn muốn làm gì?')
        ttk.Label(start, text='Có file PCAP hoặc CSV? Bắt đầu ở Phân tích file, không cần thiết bị thu Wi-Fi.',
                  style='Card.TLabel', wraplength=760).pack(fill='x', pady=(0, 6))
        actions = self.buttons(start, [('Phân tích một file', lambda: app.navigate('analysis')),
                                       ('Giám sát / Phát lại', lambda: app.navigate('live'))])
        actions[0].configure(style='Primary.TButton')
        panel = self.section('Tổng quan')
        self.metrics = MetricCards(panel, ['Mẫu đã phân tích', 'Phiên hoàn tất', 'Dự đoán bất thường', 'Cảnh báo cần xem'])
        self.metrics.pack(fill='x')
        self.chart = tk.Canvas(panel, height=180, highlightthickness=0)
        self.chart.pack(fill='x', pady=10)
        self.chart.bind('<Configure>', lambda event: self.draw())
        self.counts = None
        self.jobs = Table(self.section('Phiên gần đây'), [('filename', 'Nguồn', 290), ('mode', 'Mode', 80),
                         ('status', 'Trạng thái', 100), ('summary.samples', 'Mẫu', 80), ('created_at', 'Thời gian', 180)])
        self.jobs.pack(fill='x')
        self.buttons(self.body, [('Mở phiên đã chọn', self.open_job)])
        self.state = Readout(self.section('Trạng thái công cụ'), 4)
        self.state.pack(fill='x')

    def refresh(self):
        self.request('refresh', lambda: (self.app.api.get('/api/dashboard/stats'), self.app.api.get('/api/analysis/jobs', limit=8)))

    def received(self, result):
        data, jobs = result
        self.metrics.set([data.get(key) for key in ('samples', 'completed_sessions', 'threat_predictions', 'alerts_requiring_attention')])
        self.counts = data.get('class_counts')
        self.draw()
        self.jobs.update_rows(jobs['items'])
        modes = data.get('sessions_by_mode') or {}
        self.state.set('Dữ liệu đến từ các phiên hoàn tất đã lưu.\n' +
                       '  ·  '.join(f'{MODES.get(key, key)}: {number(value)} phiên' for key, value in modes.items()) +
                       '\nDự đoán bất thường cần đối chiếu với dữ liệu gốc; chưa phải xác nhận tấn công.')

    def draw(self):
        self.chart.delete('all')
        self.chart.configure(bg=self.app.colors['panel'])
        if not self.counts:
            self.chart.create_text(25, 30, anchor='w', fill=self.app.colors['muted'], text='Chưa có dữ liệu phân loại')
            return
        top = max(max(self.counts.values()), 1)
        width = max(self.chart.winfo_width() - 220, 100)
        for index, (name, value) in enumerate(self.counts.items()):
            y = 20 + index * 38
            self.chart.create_text(5, y + 10, anchor='w', fill=self.app.colors['text'], text=cell('predicted_label', name).split(' (')[0])
            self.chart.create_rectangle(130, y, 130 + width * value / top, y + 21, fill=self.app.colors['accent'], outline='')
            self.chart.create_text(140 + width * value / top, y + 10, anchor='w', fill=self.app.colors['text'], text=str(value))

    def open_job(self):
        row = self.jobs.selected()
        if row:
            self.app.pages['analysis'].choose_job(row['id'])
            self.app.navigate('analysis')


class Analysis(Page):
    title = 'Phân tích file'
    description = 'Chọn file → Phân tích → Đọc kết quả. Toàn bộ dữ liệu được xử lý trên máy của bạn.'

    def __init__(self, app, name):
        super().__init__(app, name)
        self.job_id = None
        self.offset, self.job_offset, self.job_total = 0, 0, 0
        self.current_job, self._local_view, self._submitted_job = None, None, None
        self._uploading, self._progress_running = False, False
        source = self.section('1. Chọn dữ liệu và bắt đầu')
        self.path, _ = self.field(source, 'File nguồn')
        self.file_hint = label(source, 'Hỗ trợ PCAP / PCAPNG chứa Wi-Fi 802.11 hoặc CSV đúng cấu trúc AWID.',
                               role='muted', wraplength=820, justify='left')
        self.file_hint.pack(fill='x', pady=(6, 8))
        self.schema_box = ttk.Frame(source, style='Card.TFrame')
        self.layout, _ = self.field(self.schema_box, 'Cấu trúc CSV', 'AWID 2 · 154/155 cột', ['AWID 2 · 154/155 cột', '75 cột theo model'])
        actions = self.buttons(source, [('Chọn file…', self.choose_file), ('Bắt đầu phân tích', self.analyze), ('Hủy tác vụ', self.cancel)])
        self.choose_button, self.analyze_button, self.cancel_button = actions
        self.analyze_button.configure(style='Primary.TButton')
        self.task_state = label(source, 'Chưa chọn file', role='muted', wraplength=820)
        self.task_state.pack(fill='x', pady=(3, 7))
        self.progress = ttk.Progressbar(source, maximum=100, mode='determinate', style='Analysis.Horizontal.TProgressbar')
        self.progress.pack(fill='x', pady=(0, 4))
        self.result = AnalysisResult(self.body)
        self.result.pack(fill='x', pady=(0, 16))
        self.result.surface = 'panel'
        result_actions = self.buttons(self.result, [('Xem chi tiết kết quả', self.show_details), ('Tạo báo cáo', self.report)])
        self.report_button = result_actions[1]
        self.tabs = ttk.Notebook(self.body)
        self.tabs.pack(fill='both', expand=True, pady=(0, 12))
        details, history, technical = [ttk.Frame(self.tabs, padding=14, style='Card.TFrame') for _ in range(3)]
        for frame, title in ((details, 'Chi tiết kết quả'), (history, 'Các lần phân tích'), (technical, 'Thông tin kỹ thuật')):
            self.tabs.add(frame, text=title)
        ttk.Label(details, text='Điểm model từ 0 đến 1, chưa hiệu chỉnh; không phải xác suất bị xâm nhập.',
                  style='CardMuted.TLabel', wraplength=760).pack(fill='x', pady=(0, 10))
        self.records = Table(details, [('source_row', 'Dòng / frame', 100), ('predicted_label', 'Model dự đoán', 185),
                             ('prediction_score', 'Điểm model', 115), ('status', 'Chất lượng', 205), ('mode', 'Nguồn', 105)], height=8)
        self.records.pack(fill='x')
        self.buttons(details, [('Trang trước', lambda: self.page(-1)), ('Trang sau', lambda: self.page(1))])
        self.paging = label(details, 'Chưa có phiên được chọn', role='muted')
        self.paging.pack(fill='x')
        self.jobs = Table(history, [('filename', 'File', 290), ('mode', 'Nguồn', 110),
                          ('status', 'Trạng thái', 140), ('summary.samples', 'Số mẫu', 85)], height=7)
        self.jobs.pack(fill='x')
        self.jobs.tree.bind('<<TreeviewSelect>>', self.selected)
        self.buttons(history, [('Trang trước', lambda: self.job_page(-1)), ('Trang sau', lambda: self.job_page(1)),
                               ('Xóa phiên đã chọn…', self.delete)])
        ttk.Label(technical, text='Dữ liệu gốc từ dịch vụ local, dành cho chẩn đoán và đối chiếu.',
                  style='CardMuted.TLabel').pack(fill='x', pady=(0, 10))
        self.info = Readout(technical, 14)
        self.info.pack(fill='x')
        self.total = 0
        self.path.trace_add('write', lambda *args: self.source_changed())
        self.render()

    def source_changed(self):
        is_csv = Path(self.path.get()).suffix.lower() == '.csv'
        if is_csv:
            self.schema_box.pack(fill='x', before=self.choose_button.master)
        else:
            self.schema_box.pack_forget()
        self.update_buttons()
        if not self.job_id and not self._uploading:
            self.task_state.configure(text='Đã chọn: ' + Path(self.path.get()).name if self.path.get() else 'Chưa chọn file')

    def update_buttons(self):
        busy = self._uploading or bool(self.current_job and self.current_job.get('status') in ('queued', 'running'))
        valid = Path(self.path.get()).suffix.lower() in ('.csv', '.pcap', '.pcapng')
        self.analyze_button.configure(state='normal' if self.app.ready and valid and not busy else 'disabled')
        self.choose_button.configure(state='disabled' if self._uploading else 'normal')
        self.cancel_button.configure(state='normal' if self.job_id and busy and not self._uploading else 'disabled')

    def render(self):
        view = self._local_view or present_analysis(self.current_job)
        self.result.set(view, self.app.colors)
        self.report_button.configure(state='normal' if view.can_report else 'disabled')
        self.update_buttons()
        if self.job_id or self._uploading or self._local_view:
            self.task_state.configure(text=view.phase + (f'  ·  {view.progress:.0f}%' if view.progress is not None else ''))
        indeterminate = (self._uploading or bool(self.current_job and self.current_job.get('status') in ('queued', 'running'))) and view.progress is None
        if indeterminate != self._progress_running:
            self.progress.stop()
            self.progress.configure(mode='indeterminate' if indeterminate else 'determinate')
            if indeterminate:
                self.progress.start(12)
            self._progress_running = indeterminate
        if not indeterminate:
            self.progress.configure(value=view.progress or 0)

    def show_details(self):
        self.tabs.select(0)
        self.after_idle(lambda: self.canvas.yview_moveto(self.tabs.winfo_y() / max(self.body.winfo_height(), 1)))

    def focus_result(self):
        self.update_idletasks()
        self.canvas.yview_moveto(max(0, self.result.winfo_y() - 6) / max(self.body.winfo_height(), 1))

    def choose_file(self):
        path = filedialog.askopenfilename(parent=self.app.root, title='Chọn dữ liệu phân tích', filetypes=[('CSV / Wi-Fi capture', '*.csv *.pcap *.pcapng')])
        if path:
            self.path.set(path)

    def analyze(self):
        path = Path(self.path.get())
        extension = path.suffix.lower()
        if extension not in {'.csv', '.pcap', '.pcapng'}:
            self.app.error(ValueError('Chọn CSV, PCAP hoặc PCAPNG'))
            return
        if self._uploading or (self.current_job and self.current_job.get('status') in ('queued', 'running')):
            return
        kind = 'csv' if extension == '.csv' else 'pcap'
        params = {'filename': path.name}
        if kind == 'csv':
            params['csv_layout'] = 'awid' if self.layout.get().startswith('AWID') else 'features'
        limit = self.app.limits.get('csv_upload_bytes' if kind == 'csv' else 'capture_upload_bytes')
        self._uploading = True
        self.job_id, self.current_job, self.offset = None, None, 0
        self.jobs.tree.selection_remove(*self.jobs.tree.selection())
        self.records.update_rows([])
        self.total = 0
        self._local_view = AnalysisPresentation('Đang mở file', 'Đang chuẩn bị phân tích…',
            path.name, 'Đang chuyển file vào dịch vụ xử lý trên máy; hãy chờ trong giây lát.')
        self.canvas.yview_moveto(0)
        self.render()
        def submitted(result):
            self._submitted_job = result['id']
            self.choose_job(result['id'])
        def failed(error):
            self._uploading = False
            self._local_view = AnalysisPresentation('Chưa bắt đầu', 'Không thể bắt đầu phân tích',
                str(error), 'Kiểm tra file đã chọn rồi thử lại.', 'bad')
            self.info.set({'error': str(error), 'code': getattr(error, 'code', None)})
            self.render()
            self.app.error(error)
        if not self.request('upload', lambda: self.app.api.request('POST', '/api/analyze/' + kind, params=params,
                                                                  upload=path, max_upload=limit), submitted, on_error=failed):
            failed(ValueError('Ứng dụng đang bận hoặc chưa sẵn sàng. Hãy thử lại sau.'))

    def choose_job(self, key):
        self.job_id, self.offset = key, 0
        self._uploading, self._local_view, self.current_job = False, None, None
        if not key:
            self.render()
        self.refresh()

    def selected(self, event=None):
        row = self.jobs.selected()
        if row and row['id'] != self.job_id:
            self.choose_job(row['id'])

    def refresh(self):
        key, offset = self.job_id, self.offset
        def load():
            jobs = self.app.api.get('/api/analysis/jobs', limit=self.app.page_size, offset=self.job_offset)
            return jobs, self.app.api.get('/api/analysis/jobs/' + key) if key else None, self.app.api.get('/api/detections', job_id=key, include_provisional='true', limit=self.app.page_size, offset=offset) if key else None
        self.request('refresh', load, lambda data: self.received(data) if self.job_id == key and self.offset == offset else None)

    def received(self, data):
        jobs, job, rows = data
        self.job_total = jobs['total']
        self.jobs.update_rows(jobs['items'])
        if job:
            self.current_job = job
            self._local_view = None
            self.info.set({k: job.get(k) for k in ('filename', 'mode', 'status', 'progress', 'error', 'summary')})
            self.records.update_rows(rows['items'])
            self.total = rows['total']
            self.paging.configure(text=f'{self.offset + 1 if self.total else 0}–{min(self.offset + self.app.page_size, self.total)} / {number(self.total)} chi tiết còn lưu')
            if job['id'] == self._submitted_job and job['status'] in ('complete', 'failed', 'cancelled'):
                self._submitted_job = None
                self.after_idle(self.focus_result)
                self.app.notice('Phân tích hoàn tất — đọc phần kết quả ngay bên dưới.' if job['status'] == 'complete' else 'Phân tích chưa hoàn tất — xem nguyên nhân và hướng dẫn bên dưới.')
        else:
            self.current_job = None
            self.records.update_rows([])
            self.total = 0
            if not self._local_view:
                self.info.set('Chọn một file hoặc mở Các lần phân tích để xem kết quả đã lưu.')
        self.render()

    def page(self, step):
        if step < 0 or self.offset + self.app.page_size < self.total:
            self.offset = max(0, self.offset + self.app.page_size * step)
            self.refresh()

    def job_page(self, step):
        if step < 0 or self.job_offset + self.app.page_size < self.job_total:
            self.job_offset = max(0, self.job_offset + self.app.page_size * step)
            self.refresh()

    def cancel(self):
        key = self.job_id
        if key:
            self.request('cancel', lambda: self.app.api.request('POST', '/api/analysis/jobs/' + key + '/cancel', {}), lambda value: self.refresh())

    def delete(self):
        key = self.job_id
        if key and messagebox.askyesno('Xóa phiên', 'Xóa phiên được chọn và dữ liệu liên quan còn lưu?', parent=self.app.root):
            self.request('delete', lambda: self.app.api.request('DELETE', '/api/analysis/jobs/' + key), lambda value: self.choose_job(None))

    def report(self):
        if self.job_id and present_analysis(self.current_job).can_report:
            self.app.pages['reports'].job.set(self.job_id)
            self.app.pages['reports'].scope.set('Chi tiết dự đoán còn lưu')
            self.app.navigate('reports')


class Live(Page):
    title = 'Giám sát và phát lại'
    description = 'Chọn Thu trực tiếp để dùng thiết bị Wi-Fi, hoặc Phát lại để đọc capture đã lưu.'

    def __init__(self, app, name):
        super().__init__(app, name)
        self.interfaces, self.networks, self.sources = {}, {}, {}
        self.states = {}
        self.notebook = ttk.Notebook(self.body)
        self.notebook.pack(fill='x', pady=(0, 14))
        live, replay = ttk.Frame(self.notebook, padding=14), ttk.Frame(self.notebook, padding=14)
        self.notebook.add(live, text='  LIVE  ')
        self.notebook.add(replay, text='  REPLAY  ')
        self.network, self.network_box = self.field(live, 'Wi-Fi cần giám sát', options=['Chọn mạng'])
        self.network_box.bind('<<ComboboxSelected>>', self.network_changed)
        self.interface, self.interface_box = self.field(live, 'Thiết bị thu Wi-Fi', options=['Chọn thiết bị'])
        self.interface_box.bind('<<ComboboxSelected>>', self.probe)
        self.bssid, _ = self.field(live, 'BSSID (tự điền hoặc nhập thủ công)')
        self.frequency, _ = self.field(live, 'Tần số đối chiếu MHz (tùy chọn)')
        self.duration, _ = self.field(live, 'Thời lượng tối đa (giây)', '60')
        self.monitor, self.record = tk.BooleanVar(value=True), tk.BooleanVar(value=False)
        self.authorized, self.ack = tk.BooleanVar(value=False), tk.BooleanVar(value=False)
        self.bssid.trace_add('write', lambda *args: self.authorized.set(False))
        for text, variable in [('Yêu cầu monitor mode', self.monitor), ('Lưu nguồn PCAP để Replay', self.record),
                               ('Tôi được phép giám sát thụ động mạng đã chọn', self.authorized),
                               ('Tôi đồng ý Start, hiểu adapter có thể mất kết nối và cần khôi phục sau Stop', self.ack)]:
            ttk.Checkbutton(live, text=text, variable=variable).pack(anchor='w', pady=4)
        self.buttons(live, [('Đọc lại Wi-Fi / thiết bị', self.discover), ('Start Monitoring', self.start), ('Stop Monitoring', lambda: self.stop('live'))])
        self.hardware = Readout(live, 5)
        self.hardware.pack(fill='x', pady=8)
        self.source, self.source_box = self.field(replay, 'Nguồn ghi nhận', options=['Chọn nguồn'])
        self.speed, _ = self.field(replay, 'Tốc độ', '1.0', ['0.25', '0.5', '1.0', '2.0', '4.0', '8.0', '16.0'])
        self.buttons(replay, [('Thêm PCAP/PCAPNG…', self.add_source), ('Start Replay', self.start_replay),
                              ('Stop Replay', lambda: self.stop('replay')), ('Xóa nguồn…', self.remove_source)])
        self.status = Readout(self.section('Trạng thái Live và Replay'), 13)
        self.status.pack(fill='x')
        self.chart = tk.Canvas(self.section('Packet rate quan sát'), height=140, highlightthickness=0)
        self.chart.pack(fill='x')
        self.chart.bind('<Configure>', lambda event: self.draw())
        self.points, self.rate_key = [], None
        self.discovered = False

    def network_changed(self, event=None):
        row = self.networks.get(self.network.get())
        if row:
            self.bssid.set(row['bssid'])
        self.authorized.set(False)

    def discover(self):
        self.request('discover', lambda: (self.app.api.get('/api/interfaces', refresh='true'), self.app.api.get('/api/wifi/connection')), self.discovered_data)

    def discovered_data(self, result):
        interfaces, networks = result
        self.interfaces = {f"{x['description']} · {x['id'][:6]}": x for x in interfaces['items']}
        self.interface_box.configure(values=list(self.interfaces))
        if self.interface.get() not in self.interfaces:
            self.interface.set('')
            self.ack.set(False)
        self.networks = {f"{x['ssid']} · {x['interface_description']}": x for x in networks.get('items', [])}
        self.network_box.configure(values=list(self.networks))
        if len(self.networks) == 1 and not self.bssid.get().strip():
            self.network.set(next(iter(self.networks)))
            self.network_changed()
        if self.network.get() not in self.networks:
            self.network.set('')
        self.hardware.set(networks.get('message', 'Chọn thiết bị để xem khả năng thu'))
        self.discovered = True
        if self.interface.get():
            self.probe()

    def probe(self, event=None):
        self.ack.set(False)
        row = self.interfaces.get(self.interface.get())
        if row:
            self.request('probe', lambda: self.app.api.get('/api/interfaces/' + row['id'] + '/capabilities', refresh='true'), self.hardware.set)

    def start(self):
        try:
            from backend.app.api.schemas import CaptureStart
            row = self.interfaces.get(self.interface.get())
            if not row:
                raise ValueError('Chọn thiết bị thu Wi-Fi')
            body = CaptureStart(interface_id=row['id'], network_bssid=self.bssid.get().strip(),
                                frequency_mhz=int(self.frequency.get()) if self.frequency.get().strip() else None,
                                duration_seconds=int(self.duration.get()), authorized=self.authorized.get(),
                                monitor_mode_ack=self.ack.get(), monitor_mode=self.monitor.get(), record_capture=self.record.get()).model_dump()
        except Exception as exc:
            self.app.error(exc)
            return
        self.request('start', lambda: self.app.api.request('POST', '/api/capture/start', body), lambda value: self.refresh())

    def stop(self, mode):
        state = self.states.get(mode, {})
        if state.get('active'):
            self.request('stop', lambda: self.app.api.request('POST', '/api/' + ('capture' if mode == 'live' else 'replay') + '/stop', {'session_id': state['session_id']}), lambda value: self.refresh())

    def add_source(self):
        path = filedialog.askopenfilename(parent=self.app.root, title='Nguồn Replay thực', filetypes=[('Wi-Fi capture', '*.pcap *.pcapng')])
        if path:
            self.request('source_upload', lambda: self.app.api.request('POST', '/api/replay/sources', params={'filename': Path(path).name},
                         upload=path, max_upload=self.app.limits.get('capture_upload_bytes')), lambda value: self.refresh())

    def start_replay(self):
        source = self.sources.get(self.source.get())
        if not source:
            self.app.error(ValueError('Chọn nguồn Replay'))
            return
        body = {'source_id': source['id'], 'speed': float(self.speed.get())}
        self.request('start_replay', lambda: self.app.api.request('POST', '/api/replay/start', body), lambda value: self.refresh())

    def remove_source(self):
        source = self.sources.get(self.source.get())
        if source and messagebox.askyesno('Xóa nguồn', 'Xóa bản capture đang lưu trong ứng dụng?', parent=self.app.root):
            self.request('remove_source', lambda: self.app.api.request('DELETE', '/api/replay/sources/' + source['id']), lambda value: self.refresh())

    def refresh(self):
        if not self.discovered:
            self.discover()
        self.request('refresh', lambda: (self.app.api.get('/api/capture/status'), self.app.api.get('/api/replay/status'), self.app.api.get('/api/replay/sources', limit=100)))

    def received(self, data):
        live, replay, sources = data
        self.states = {'live': live, 'replay': replay}
        lines = []
        for mode, state in self.states.items():
            rate = state.get('packet_rate')
            lines.extend([f"{mode.upper()}  ·  {state['status']}",
                          f"Packet rate: {'—' if rate is None else f'{rate:.2f} gói/s'}  |  Mẫu: {state['processed_samples']}",
                          '802.11 thực thu: ' + ('Không áp dụng cho Replay' if mode == 'replay' else 'Đã xác minh' if state['capture_verified'] else 'Chưa xác minh')])
            if state.get('last_prediction'):
                prediction = state['last_prediction']
                lines.append(f"Dự đoán: {show(prediction.get('predicted_label'))}  |  Score: {show(prediction.get('prediction_score'))} (chưa hiệu chỉnh)  |  {show(prediction.get('status'))}")
            for name in ('capture_error', 'error'):
                if state.get(name):
                    lines.append(f"{state[name]['code']}: {state[name]['message']}")
            if state.get('adapter_restoration'):
                lines.append('Khôi phục adapter: ' + state['adapter_restoration']['status'])
            if state.get('queue'):
                lines.append(f"Queue: {state['queue']['items']} / {state['queue']['item_limit']}  |  Gói rơi tại queue: {state['dropped_packets']}  |  Driver/kernel: chưa đo được")
            lines.append('')
        self.status.set('\n'.join(lines))
        self.sources = {f"{x['filename']} · {x['id'][:8]}": x for x in sources['items']}
        self.source_box.configure(values=list(self.sources))
        if self.source.get() not in self.sources:
            self.source.set('')
        active = live if live.get('active') else replay if replay.get('active') else None
        if active and active.get('packet_rate') is not None:
            key = (active['session_id'], active.get('rate_sampled_at'))
            if key != self.rate_key:
                if self.rate_key and self.rate_key[0] != key[0]:
                    self.points.clear()
                self.rate_key = key
                self.points.append(active['packet_rate'])
                self.points = self.points[-300:]
                self.draw()

    def draw(self):
        self.chart.delete('all')
        self.chart.configure(bg=self.app.colors['panel'])
        if not self.points:
            self.chart.create_text(15, 25, anchor='w', text='Chưa có packet rate quan sát', fill=self.app.colors['muted'])
            return
        maximum = max(max(self.points), 1)
        width = max(self.chart.winfo_width() - 30, 20)
        points = [coordinate for i, value in enumerate(self.points) for coordinate in (15 + width * i / max(len(self.points) - 1, 1), 120 - 95 * value / maximum)]
        if len(points) >= 4:
            self.chart.create_line(*points, fill=self.app.colors['accent'], width=2)
        self.chart.create_text(15, 10, anchor='w', text=f'{self.points[-1]:.2f} gói/s • {maximum:.2f} max', fill=self.app.colors['text'])


class History(Page):
    title = 'Lịch sử kết quả'
    description = 'Tra cứu kết quả còn lưu của các phiên hoàn tất. Score không phải xác suất bị xâm nhập.'

    def __init__(self, app, name):
        super().__init__(app, name)
        self.offset, self.total = 0, 0
        self.filters = {}
        filters = self.section('Bộ lọc')
        self.query, _ = self.field(filters, 'Từ khóa')
        self.mode, _ = self.field(filters, 'Nguồn', 'Tất cả', ['Tất cả', 'offline', 'replay', 'live'])
        self.quality, _ = self.field(filters, 'Chất lượng', 'Tất cả', ['Tất cả', 'predicted', 'low_confidence', 'insufficient_data'])
        self.category, _ = self.field(filters, 'Nhóm model', 'Tất cả', ['Tất cả', '0 · Normal', '1 · Flooding', '2 · Impersonation', '3 · Injection'])
        self.from_time, _ = self.field(filters, 'Từ thời gian ISO (tùy chọn)')
        self.to_time, _ = self.field(filters, 'Đến thời gian ISO (tùy chọn)')
        self.buttons(filters, [('Áp dụng', self.apply)])
        self.table = Table(self.body, [('filename', 'Nguồn', 180), ('source_row', 'Dòng/frame', 90), ('mode', 'Mode', 75),
                          ('predicted_label', 'Nhóm', 125), ('prediction_score', 'Score', 90), ('status', 'Chất lượng', 120)])
        self.table.pack(fill='x', pady=8)
        self.table.tree.bind('<<TreeviewSelect>>', lambda event: self.detail.set(self.table.selected() or 'Chọn một dòng'))
        self.buttons(self.body, [('Trang trước', lambda: self.page(-1)), ('Trang sau', lambda: self.page(1))])
        self.paging = self.note('Đang đọc lịch sử…')
        self.detail = Readout(self.section('Bằng chứng / chi tiết'), 7)
        self.detail.pack(fill='x')
        review = self.section('Lập cảnh báo review thủ công từ dòng đã chọn')
        self.review_title, _ = self.field(review, 'Tiêu đề')
        self.review_note, _ = self.field(review, 'Bằng chứng / ghi chú')
        self.review_severity, _ = self.field(review, 'Mức xem xét', 'low', ['low', 'medium', 'high'])
        self.buttons(review, [('Lập cảnh báo review', self.create_review)])

    def create_review(self):
        row = self.table.selected()
        if not row:
            self.app.error(ValueError('Chọn một kết quả để review'))
            return
        body = {'detection_id': row['id'], 'title': self.review_title.get().strip(),
                'note': self.review_note.get().strip(), 'severity': self.review_severity.get()}
        self.request('create_review', lambda: self.app.api.request('POST', '/api/alerts', body), lambda value: self.app.notice('Đã lưu cảnh báo review thủ công'))

    def apply(self):
        self.offset = 0
        self.filters = dict(q=self.query.get()[:128], mode=None if self.mode.get() == 'Tất cả' else self.mode.get(),
                            status=None if self.quality.get() == 'Tất cả' else self.quality.get(),
                            class_id=None if self.category.get() == 'Tất cả' else int(self.category.get()[0]),
                            from_time=self.from_time.get().strip(), to_time=self.to_time.get().strip())
        self.refresh()

    def page(self, step):
        if step < 0 or self.offset + self.app.page_size < self.total:
            self.offset = max(0, self.offset + self.app.page_size * step)
            self.refresh()

    def refresh(self):
        params = dict(self.filters, limit=self.app.page_size, offset=self.offset)
        self.request('refresh', lambda: self.app.api.get('/api/history', **params),
                     lambda data: self.received(data) if params == dict(self.filters, limit=self.app.page_size, offset=self.offset) else None)

    def received(self, data):
        self.table.update_rows(data['items'])
        self.total = data['total']
        self.paging.configure(text=f'{data["offset"]}–{min(data["offset"] + data["limit"], self.total)} / {self.total} kết quả')


class Alerts(Page):
    title = 'Cảnh báo cần xem'
    description = 'Sự kiện do policy hoặc review tổng hợp. Dự đoán chưa phải xác nhận tấn công.'

    def __init__(self, app, name):
        super().__init__(app, name)
        self.offset, self.total, self.current = 0, 0, None
        self.filters = {}
        filters = self.section('Bộ lọc')
        self.query, _ = self.field(filters, 'Từ khóa')
        self.lifecycle, _ = self.field(filters, 'Trạng thái', 'Tất cả', ['Tất cả', 'open', 'investigating', 'resolved'])
        self.severity, _ = self.field(filters, 'Mức độ', 'Tất cả', ['Tất cả', 'low', 'medium', 'high'])
        self.mode, _ = self.field(filters, 'Nguồn', 'Tất cả', ['Tất cả', 'offline', 'replay', 'live'])
        self.buttons(filters, [('Lọc', self.apply)])
        self.table = Table(self.body, [('title', 'Sự kiện', 260), ('severity', 'Mức độ', 80), ('status', 'Trạng thái', 100),
                          ('sample_count', 'Số mẫu', 70), ('mode', 'Nguồn', 70), ('evidence_status', 'Bằng chứng', 110)])
        self.table.pack(fill='x', pady=8)
        self.table.tree.bind('<<TreeviewSelect>>', self.selected)
        self.buttons(self.body, [('Trang trước', lambda: self.page(-1)), ('Trang sau', lambda: self.page(1))])
        self.paging = self.note('Chưa có dữ liệu')
        self.detail = Readout(self.section('Bằng chứng và khuyến nghị phòng thủ'), 10)
        self.detail.pack(fill='x')
        review = self.section('Review sự kiện được chọn')
        self.next_status, _ = self.field(review, 'Trạng thái xử lý', 'investigating', ['open', 'investigating', 'resolved'])
        self.review_severity, _ = self.field(review, 'Mức độ sau review', 'policy', ['policy', 'low', 'medium', 'high'])
        self.note_text, _ = self.field(review, 'Ghi chú review')
        self.buttons(review, [('Lưu review', self.save)])

    def apply(self):
        self.offset = 0
        self.filters = dict(q=self.query.get()[:128], status=None if self.lifecycle.get() == 'Tất cả' else self.lifecycle.get(),
                            severity=None if self.severity.get() == 'Tất cả' else self.severity.get(),
                            mode=None if self.mode.get() == 'Tất cả' else self.mode.get())
        self.refresh()

    def page(self, step):
        if step < 0 or self.offset + self.app.page_size < self.total:
            self.offset = max(0, self.offset + self.app.page_size * step)
            self.refresh()

    def refresh(self):
        params = dict(self.filters, limit=self.app.page_size, offset=self.offset)
        self.request('refresh', lambda: self.app.api.get('/api/alerts', **params),
                     lambda data: self.received(data) if params == dict(self.filters, limit=self.app.page_size, offset=self.offset) else None)

    def received(self, data):
        self.table.update_rows(data['items'])
        self.total = data['total']
        self.paging.configure(text=f'{data["offset"]}–{min(data["offset"] + self.app.page_size, self.total)} / {self.total} sự kiện')

    def selected(self, event=None):
        row = self.table.selected()
        if row:
            self.request('detail', lambda: self.app.api.get('/api/alerts/' + row['id']), self.detail_received)

    def detail_received(self, value):
        self.current = value
        self.detail.set(value)

    def save(self):
        if not self.current:
            return
        key = self.current['id']
        body = {'status': self.next_status.get(), 'reviewed_sample_count': self.current['sample_count']}
        if self.review_severity.get() == 'policy':
            body['use_policy_severity'] = True
        else:
            body['severity'] = self.review_severity.get()
        if self.note_text.get().strip():
            body['note'] = self.note_text.get().strip()[:1000]
        self.request('review', lambda: self.app.api.request('PATCH', '/api/alerts/' + key, body), lambda value: self.refresh())


class Model(Page):
    title = 'Thông tin mô hình AI'
    description = 'AI đọc thông tin từ gói Wi-Fi để đưa ra dự đoán. Kết quả cần được đối chiếu với dữ liệu thực tế.'

    def __init__(self, app, name):
        super().__init__(app, name)
        explanation = self.section('AI sử dụng thông tin gì?')
        label(explanation, 'AI đọc các thông tin như độ dài gói tin, loại gói, tần số và cường độ tín hiệu. '
              'Mỗi loại gói có thể chứa những thông tin khác nhau. Nếu file cung cấp quá ít thông tin, '
              'bạn cần kiểm tra thêm trước khi sử dụng kết quả.',
              wraplength=760, justify='left').pack(fill='x')
        self.info = Readout(self.section('Thông tin kỹ thuật / kết quả huấn luyện đã lưu'), 11)
        self.info.pack(fill='x')
        filters = self.section('Chi tiết kỹ thuật · 75 thông tin đầu vào')
        self.query, _ = self.field(filters, 'Tìm theo tên cột hoặc trường Wi-Fi')
        self.query.trace_add('write', lambda *args: self.render_features())
        self.table = Table(filters, [('feature', 'Feature', 100), ('awid_index', 'AWID index', 90), ('awid_field', 'AWID field', 230), ('tshark_field', 'TShark field', 230)], height=12)
        self.table.pack(fill='x', pady=8)
        self.features = []
        self.visuals = self.section('Biểu đồ training đã lưu')
        self.images = []
        self.loaded = False

    def refresh(self):
        if not self.loaded:
            self.request('refresh', lambda: (self.app.api.get('/api/model/info'), self.app.api.get('/api/model/insights')))

    def received(self, data):
        info, mapping = data
        self.info.set(info)
        self.features = mapping['features']
        self.render_features()
        for widget in self.visuals.winfo_children():
            widget.destroy()
        self.images.clear()
        for name in ('confusion_matrix.png', 'feature_importance.png'):
            path = ROOT / 'saved_models' / name
            if path.is_file():
                image = tk.PhotoImage(file=str(path))
                factor = max(1, (image.width() + 699) // 700)
                image = image.subsample(factor)
                self.images.append(image)
                ttk.Label(self.visuals, image=image).pack(pady=10)
        self.loaded = True

    def render_features(self):
        term = self.query.get().strip().lower()
        self.table.update_rows([row for row in self.features if term in show(row).lower()])


class Reports(Page):
    title = 'Báo cáo'
    description = 'Xuất báo cáo theo phiên hoàn tất. CSV chi tiết/sự kiện hoặc PDF tóm tắt nếu có font và thư viện.'

    def __init__(self, app, name):
        super().__init__(app, name)
        self.offset, self.total = 0, 0
        self.job_options = {}
        form = self.section('Tạo báo cáo')
        self.job, self.job_box = self.field(form, 'Phiên đã phân tích', options=['Chọn phiên'])
        self.scope, _ = self.field(form, 'Nội dung báo cáo', 'Chi tiết dự đoán còn lưu', ['Chi tiết dự đoán còn lưu', 'Sự kiện cần xem xét'])
        self.format, _ = self.field(form, 'Định dạng', 'csv', ['csv', 'pdf'])
        self.capability = ttk.Label(form, text='Đang kiểm tra khả năng xuất…')
        self.capability.pack(anchor='w', pady=6)
        self.buttons(form, [('Tạo báo cáo', self.create)])
        self.table = Table(self.body, [('id', 'ID báo cáo', 235), ('format', 'Định dạng', 80), ('scope', 'Phạm vi', 150),
                          ('status', 'Trạng thái', 90), ('created_at', 'Thời gian', 190)], height=12)
        self.table.pack(fill='x', pady=8)
        self.buttons(self.body, [('Lưu file về máy…', self.download), ('Xóa báo cáo…', self.delete),
                                ('Trang trước', lambda: self.page(-1)), ('Trang sau', lambda: self.page(1))])
        self.paging = self.note('Đang đọc báo cáo…')
        self.limits = Readout(self.section('Phạm vi / giới hạn xuất'), 5)
        self.limits.pack(fill='x')

    def refresh(self):
        offset = self.offset
        self.request('refresh', lambda: (self.app.api.get('/api/reports', limit=self.app.page_size, offset=offset), self.app.api.get('/api/analysis/jobs', status='complete', limit=200), self.app.api.get('/api/reports/capabilities')),
                     lambda data: self.received(data) if self.offset == offset else None)

    def page(self, step):
        if step < 0 or self.offset + self.app.page_size < self.total:
            self.offset = max(0, self.offset + self.app.page_size * step)
            self.refresh()

    def received(self, data):
        reports, jobs, capabilities = data
        self.total = reports['total']
        self.paging.configure(text=f'{reports["offset"]}–{min(reports["offset"] + self.app.page_size, self.total)} / {self.total} báo cáo')
        self.table.update_rows(reports['items'])
        self.job_options = {f"{row['filename']} · {number((row.get('summary') or {}).get('samples'))} mẫu · {row['id'][:6]}": row['id'] for row in jobs['items']}
        self.job_box.configure(values=list(self.job_options))
        selected = self.job.get()
        for text, key in self.job_options.items():
            if selected == key:
                self.job.set(text)
                break
        self.capability.configure(text='CSV sẵn sàng • PDF ' + ('sẵn sàng' if capabilities.get('pdf') else 'chưa sẵn sàng'))
        self.limits.set(capabilities)

    def create(self):
        scopes = {'Chi tiết dự đoán còn lưu': 'retained_detections', 'Sự kiện cần xem xét': 'threat_events'}
        body = {'job_id': self.job_options.get(self.job.get(), self.job.get()), 'scope': scopes.get(self.scope.get(), self.scope.get()), 'format': self.format.get()}
        self.request('create', lambda: self.app.api.request('POST', '/api/reports', body), lambda value: self.refresh())

    def download(self):
        row = self.table.selected()
        if not row:
            return
        extension = '.' + row.get('format', 'csv')
        path = filedialog.asksaveasfilename(parent=self.app.root, title='Lưu báo cáo', initialfile='wifi-report-' + row['id'][:8] + extension,
                                          defaultextension=extension, filetypes=[('Report', '*' + extension)], confirmoverwrite=True)
        if path:
            self.request('download', lambda: self.app.api.download(row['id'], path), lambda value: self.app.notice('Đã lưu báo cáo: ' + value['path']))

    def delete(self):
        row = self.table.selected()
        if row and messagebox.askyesno('Xóa báo cáo', 'Xóa báo cáo đang lưu trong ứng dụng?', parent=self.app.root):
            self.request('delete', lambda: self.app.api.request('DELETE', '/api/reports/' + row['id']), lambda value: self.refresh())


class Settings(Page):
    title = 'Cài đặt'
    description = 'Cấu hình cho phiên phân tích mới. Thay đổi không train lại hoặc ghi đè model.'

    def __init__(self, app, name):
        super().__init__(app, name)
        form = self.section('Tùy chọn vận hành')
        self.threshold, _ = self.field(form, 'Ngưỡng low confidence (0–1)')
        self.batch, _ = self.field(form, 'Batch', options=['32', '64', '128', '256', '512'])
        self.page_size, _ = self.field(form, 'Số dòng mặc định (1–200)')
        self.theme, _ = self.field(form, 'Giao diện', options=['dark', 'light'])
        self.buttons(form, [('Lưu cài đặt', self.save), ('Tải lại', self.reload)])
        self.info = Readout(self.section('Tài nguyên và giới hạn thực tế'), 16)
        self.info.pack(fill='x')
        self.loaded = False

    def reload(self):
        self.loaded = False
        self.refresh()

    def refresh(self):
        if not self.loaded:
            self.request('refresh', lambda: self.app.api.get('/api/settings'))

    def received(self, data):
        values = data['settings']
        for key, variable in [('confidence_threshold', self.threshold), ('batch_size', self.batch), ('page_size', self.page_size), ('theme', self.theme)]:
            variable.set(str(values[key]))
        self.app.limits = data['read_only_limits']
        self.app.page_size = values['page_size']
        self.info.set(data['read_only_limits'])
        self.loaded = True
        self.app.theme(values['theme'])

    def save(self):
        try:
            body = {'confidence_threshold': float(self.threshold.get()), 'batch_size': int(self.batch.get()), 'page_size': int(self.page_size.get()), 'theme': self.theme.get()}
        except ValueError as exc:
            self.app.error(exc)
            return
        def saved(value):
            self.app.page_size = value['settings']['page_size']
            self.app.theme(value['settings']['theme'])
            self.app.notice('Đã lưu cài đặt')
        self.request('save', lambda: self.app.api.request('PUT', '/api/settings', body), saved)


class Desktop:
    PAGE_TYPES = [('dashboard', 'Tổng quan', Dashboard), ('analysis', 'Phân tích file', Analysis), ('live', 'Giám sát Wi-Fi', Live),
                  ('alerts', 'Cảnh báo', Alerts), ('history', 'Lịch sử kết quả', History), ('model', 'Mô hình AI', Model),
                  ('reports', 'Báo cáo', Reports), ('settings', 'Cài đặt', Settings)]

    def __init__(self, root, host):
        self.root, self.host = root, host
        self.colors, self.limits, self.page_size = LIGHT, {}, 50
        self.font_size, self.theme_name = 13, 'light'
        self.worker = Worker()
        self.api, self.events = None, None
        self.ready, self.closing, self.closed = False, False, threading.Event()
        self.close_error = None
        self.page, self.last_refresh, self.last_health = 'dashboard', 0., 0.
        root.title('WiFi Sentinel AI · Desktop')
        root.geometry(f'{min(1280, root.winfo_screenwidth() - 60)}x{min(860, root.winfo_screenheight() - 90)}')
        root.minsize(980, 640)
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.report_callback_exception = self.callback_error
        self.style = ttk.Style(root)
        self.style.theme_use('clam')
        shell = ttk.Frame(root)
        shell.pack(fill='both', expand=True)
        sidebar = ttk.Frame(shell, padding=16, style='Sidebar.TFrame', width=260)
        sidebar.surface = 'panel'
        sidebar.pack(side='left', fill='y')
        sidebar.pack_propagate(False)
        ttk.Label(sidebar, text='WiFi Sentinel', style='Brand.TLabel').pack(anchor='w', pady=(10, 5))
        ttk.Label(sidebar, text='Phân tích & giám sát Wi-Fi', style='Muted.TLabel', wraplength=222).pack(anchor='w', pady=(0, 25))
        ttk.Label(sidebar, text='Dữ liệu lưu trên máy', style='Muted.TLabel').pack(side='bottom', anchor='w', pady=15)
        nav_area = ttk.Frame(sidebar, style='Sidebar.TFrame')
        nav_area.pack(fill='both', expand=True)
        self.nav_canvas = tk.Canvas(nav_area, highlightthickness=0)
        nav_scroll = ttk.Scrollbar(nav_area, orient='vertical', command=self.nav_canvas.yview)
        self.nav_canvas.configure(yscrollcommand=nav_scroll.set)
        nav_scroll.pack(side='right', fill='y')
        self.nav_canvas.pack(side='left', fill='both', expand=True)
        self.nav_content = ttk.Frame(self.nav_canvas, style='Sidebar.TFrame')
        nav_window = self.nav_canvas.create_window(0, 0, anchor='nw', window=self.nav_content)
        self.nav_content.bind('<Configure>', lambda event: self.nav_canvas.configure(scrollregion=self.nav_canvas.bbox('all')))
        self.nav_canvas.bind('<Configure>', lambda event: self.nav_canvas.itemconfigure(nav_window, width=event.width))
        self.nav = {}
        for key, title, page_type in self.PAGE_TYPES:
            button = ttk.Button(self.nav_content, text=title, style='Nav.TButton', command=lambda name=key: self.navigate(name))
            button.pack(fill='x', pady=4)
            self.nav[key] = button
        main = ttk.Frame(shell)
        main.pack(side='right', fill='both', expand=True)
        toolbar = self.toolbar = ttk.Frame(main, padding=(20, 10))
        toolbar.pack(fill='x')
        toolbar.columnconfigure(0, weight=1)
        self.connection = ttk.Label(toolbar, text='Đang khởi động…', wraplength=330)
        self.connection.grid(row=0, column=0, sticky='w')
        self.toolbar_controls = ttk.Frame(toolbar)
        self.toolbar_controls.grid(row=0, column=1, sticky='e')
        ttk.Button(self.toolbar_controls, text='Làm mới', command=self.refresh).pack(side='right', padx=(12, 0))
        ttk.Button(self.toolbar_controls, text='A+', width=3, command=lambda: self.adjust_font(1)).pack(side='right')
        self.font_display = ttk.Label(self.toolbar_controls, text='Chữ 13')
        self.font_display.pack(side='right', padx=8)
        ttk.Button(self.toolbar_controls, text='A−', width=3, command=lambda: self.adjust_font(-1)).pack(side='right')
        toolbar.bind('<Configure>', lambda event: self.layout_toolbar())
        self.banner = label(main, '', role='muted', wraplength=1000, justify='left', padx=20, pady=6)
        self.banner.pack(fill='x')
        main.bind('<Configure>', lambda event: self.banner.configure(wraplength=max(240, event.width - 40)))
        self.stack = ttk.Frame(main)
        self.stack.pack(fill='both', expand=True)
        self.stack.rowconfigure(0, weight=1)
        self.stack.columnconfigure(0, weight=1)
        self.pages = {name: cls(self, name) for name, title, cls in self.PAGE_TYPES}
        for page in self.pages.values():
            page.grid(row=0, column=0, sticky='nsew')
        self.theme('light')
        self.navigate('dashboard')
        root.bind_all('<MouseWheel>', self.scroll)
        root.bind_all('<Button-4>', self.scroll)
        root.bind_all('<Button-5>', self.scroll)
        root.bind('<Control-plus>', lambda event: self.adjust_font(1))
        root.bind('<Control-equal>', lambda event: self.adjust_font(1))
        root.bind('<Control-minus>', lambda event: self.adjust_font(-1))
        try:
            host.start()
        except Exception as exc:
            self.error(exc)
        root.after(100, self.tick)

    def callback_error(self, cls, exc, trace):
        logging.getLogger(__name__).error('Desktop callback failed', exc_info=(cls, exc, trace))
        self.error(exc)

    def work(self, key, function, callback, on_error=None):
        if not self.ready or self.closing:
            return False
        return self.worker.submit(key, function, callback, on_error or self.error)

    def error(self, exc):
        self.banner.configure(text=(getattr(exc, 'code', '') + ' · ' + str(exc))[:1800], fg=self.colors['bad'])

    def notice(self, text):
        self.banner.configure(text=text, fg=self.colors['muted'])

    def navigate(self, page):
        self.page = page
        self.pages[page].tkraise()
        for key, button in self.nav.items():
            button.configure(style='SelectedNav.TButton' if key == page else 'Nav.TButton')
        self.refresh()

    def refresh(self):
        if self.ready and not self.closing:
            self.pages[self.page].refresh()
            self.last_refresh = time.monotonic()

    def scroll(self, event):
        if event.widget.winfo_class() in ('Treeview', 'Text', 'TCombobox', 'TEntry', 'Entry'):
            return
        direction = -1 if getattr(event, 'num', 0) == 4 or getattr(event, 'delta', 0) > 0 else 1
        current = event.widget
        while current is not None:
            if current is self.nav_content or current is self.nav_canvas:
                self.nav_canvas.yview_scroll(direction * 3, 'units')
                return
            current = getattr(current, 'master', None)
        self.pages[self.page].canvas.yview_scroll(direction * 3, 'units')

    def adjust_font(self, delta):
        self.font_size = min(16, max(12, self.font_size + delta))
        self.font_display.configure(text=f'Chữ {self.font_size}')
        self.theme(self.theme_name)

    def layout_toolbar(self):
        width = max(240, self.toolbar.winfo_width() - 40)
        self.connection.configure(wraplength=min(330, width))
        stacked = width < self.connection.winfo_reqwidth() + self.toolbar_controls.winfo_reqwidth() + 20
        self.connection.grid_configure(columnspan=2 if stacked else 1)
        self.toolbar_controls.grid_configure(row=1 if stacked else 0, column=0 if stacked else 1,
                                            columnspan=2 if stacked else 1, pady=(8, 0) if stacked else 0)

    def theme(self, value):
        self.theme_name = value
        self.colors = LIGHT if value == 'light' else DARK
        c = self.colors
        fs, delta = self.font_size, self.font_size - 12
        for name in ('TkDefaultFont', 'TkTextFont', 'TkMenuFont', 'TkHeadingFont'):
            tkfont.nametofont(name, root=self.root).configure(family='Segoe UI', size=fs)
        self.root.option_add('*TCombobox*Listbox.font', ('Segoe UI', fs))
        self.root.option_add('*TCombobox*Listbox.background', c['panel'])
        self.root.option_add('*TCombobox*Listbox.foreground', c['text'])
        self.style.configure('.', font=('Segoe UI', fs), background=c['bg'], foreground=c['text'], fieldbackground=c['field'])
        self.style.configure('TFrame', background=c['bg'])
        self.style.configure('Card.TFrame', background=c['panel'])
        self.style.configure('Inset.TFrame', background=c['field'])
        self.style.configure('Card.TLabel', background=c['panel'], foreground=c['text'])
        self.style.configure('CardMuted.TLabel', background=c['panel'], foreground=c['muted'], font=('Segoe UI', fs - 1))
        self.style.configure('InsetMuted.TLabel', background=c['field'], foreground=c['muted'], font=('Segoe UI', fs - 1))
        self.style.configure('Metric.TLabel', background=c['field'], foreground=c['text'], font=('Segoe UI Semibold', 25 + delta))
        self.style.configure('ResultTitle.TLabel', background=c['panel'], foreground=c['text'], font=('Segoe UI Semibold', 20 + delta))
        self.style.configure('Badge.TLabel', background=c['panel'], foreground=c['accent'], font=('Segoe UI Semibold', fs))
        self.style.configure('Sidebar.TFrame', background=c['panel'])
        self.style.configure('TLabel', background=c['bg'], foreground=c['text'])
        self.style.configure('Muted.TLabel', background=c['panel'], foreground=c['muted'], font=('Segoe UI', fs - 2))
        self.style.configure('Brand.TLabel', background=c['panel'], foreground=c['accent'], font=('Segoe UI Semibold', 18 + delta))
        self.style.configure('TButton', background=c['panel'], foreground=c['text'], padding=(14, 10), borderwidth=1)
        self.style.map('TButton', background=[('disabled', c['field']), ('active', c['selected'])], foreground=[('disabled', c['muted']), ('active', c['text'])])
        self.style.configure('Primary.TButton', background=c['primary'], foreground=c['on_accent'], font=('Segoe UI Semibold', fs), padding=(18, 10))
        self.style.map('Primary.TButton', background=[('disabled', c['field']), ('active', '#1b438d')], foreground=[('disabled', c['muted']), ('active', c['on_accent'])])
        self.style.configure('Nav.TButton', anchor='w', padding=(12, 9), borderwidth=0, font=('Segoe UI', fs - 1))
        self.style.configure('SelectedNav.TButton', background=c['selected'], foreground=c['accent'], anchor='w', padding=(12, 9), font=('Segoe UI Semibold', fs - 1))
        self.style.map('SelectedNav.TButton', background=[('active', c['selected'])], foreground=[('active', c['accent'])])
        self.style.configure('TEntry', fieldbackground=c['field'], foreground=c['text'], padding=7)
        self.style.configure('TCombobox', fieldbackground=c['field'], foreground=c['text'], padding=6)
        self.style.map('TCombobox', fieldbackground=[('readonly', c['field'])], foreground=[('readonly', c['text'])])
        self.style.configure('TLabelframe', background=c['panel'], bordercolor=c['line'], borderwidth=1)
        self.style.configure('TLabelframe.Label', background=c['bg'], foreground=c['text'], font=('Segoe UI Semibold', fs))
        self.style.configure('Treeview', background=c['panel'], fieldbackground=c['panel'], foreground=c['text'], rowheight=39 + delta * 3, borderwidth=0, font=('Segoe UI', fs - 1))
        self.style.configure('Treeview.Heading', background=c['field'], foreground=c['text'], padding=(10, 12), font=('Segoe UI Semibold', fs - 1))
        self.style.map('Treeview', background=[('selected', c['selected'])], foreground=[('selected', c['text'])])
        self.style.configure('TNotebook', background=c['bg'], borderwidth=0)
        self.style.configure('TNotebook.Tab', background=c['field'], foreground=c['muted'], padding=(16, 10))
        self.style.map('TNotebook.Tab', background=[('selected', c['panel'])], foreground=[('selected', c['accent'])])
        self.style.configure('Analysis.Horizontal.TProgressbar', background=c['primary'], troughcolor=c['field'], thickness=9, borderwidth=0)
        self.style.configure('TCheckbutton', background=c['bg'], foreground=c['text'])
        def surface(widget):
            current = widget
            while current is not None:
                if hasattr(current, 'surface'):
                    return c[current.surface]
                current = getattr(current, 'master', None)
            return c['bg']
        def visit(widget):
            if isinstance(widget, tk.Text):
                widget.configure(bg=c['panel'], fg=c['text'], insertbackground=c['text'], selectbackground=c['selected'], selectforeground=c['text'])
            elif isinstance(widget, tk.Label):
                widget.configure(bg=surface(widget), fg=c.get(getattr(widget, 'tone', 'text'), c['text']))
            elif isinstance(widget, tk.Canvas):
                widget.configure(bg=surface(widget))
            if isinstance(widget, (tk.Label, tk.Text)):
                if not hasattr(widget, 'base_font'):
                    font = tkfont.Font(root=self.root, font=widget.cget('font'))
                    widget.base_font = font.actual()
                font = widget.base_font
                widget.configure(font=(font['family'], font['size'] + delta, font['weight'], font['slant']))
            if isinstance(widget, Table):
                for tag, color in [('even', c['panel']), ('odd', c['field'])]:
                    widget.tree.tag_configure(tag, background=color, foreground=c['text'])
                for tag in ('bad', 'warn'):
                    widget.tree.tag_configure(tag, foreground=c[tag])
            for child in widget.winfo_children():
                visit(child)
        visit(self.root)
        self.connection.configure(foreground=c['good'] if self.ready else c['muted'])
        self.root.after_idle(self.layout_toolbar)
        if hasattr(self, 'pages'):
            self.pages['dashboard'].draw()
            self.pages['live'].draw()
            self.pages['analysis'].render()

    def tick(self):
        self.worker.drain()
        if self.closing:
            if self.close_error:
                self.closing = False
                self.error(RuntimeError(self.close_error))
                self.close_error = None
            if self.closed.is_set():
                self.root.destroy()
                return
            self.root.after(100, self.tick)
            return
        if not self.ready and self.host.ready:
            self.api = LocalClient(self.host.port)
            self.events = EventWatcher(self.host.port)
            self.ready = True
            self.notice('Sẵn sàng. Chọn Phân tích file để bắt đầu với CSV hoặc capture đã có.')
            self.pages['settings'].refresh()
            self.refresh()
        elif not self.ready and self.host.error:
            self.connection.configure(text='Chưa khởi động được dịch vụ local')
            self.error(RuntimeError(self.host.error))
        if self.ready:
            now = time.monotonic()
            if now - self.last_health >= 5:
                self.work('health', lambda: self.api.get('/api/health'), self.health_received)
                self.last_health = now
            if (self.events.changed.is_set() and now - self.last_refresh >= 1) or now - self.last_refresh >= 3:
                self.events.changed.clear()
                self.refresh()
        self.root.after(100, self.tick)

    def health_received(self, value):
        self.health = value
        self.connection.configure(text=('AI sẵn sàng' if value.get('model_loaded') else 'AI chưa sẵn sàng') +
                                  '  ·  ' + ('Đã kết nối' if self.events.connected else 'Đang nối lại') +
                                  ('  ·  Cần kiểm tra vận hành' if value['status'] != 'ok' else ''),
                                  foreground=self.colors['good'] if value['status'] == 'ok' else self.colors['warn'])

    def close(self):
        if self.closing:
            return
        jobs = getattr(self, 'health', {}).get('jobs', {})
        if (jobs.get('stream_active') or jobs.get('admitted_uploads_and_jobs')) and not messagebox.askyesno(
                'Dừng tác vụ và đóng', 'Có tác vụ đang hoạt động. Dừng tác vụ và đóng ứng dụng?', parent=self.root):
            return
        self.closing = True
        self.notice('Đang dừng tác vụ, đóng kết nối và giải phóng tài nguyên…')
        def finish():
            if self.events:
                self.events.close()
            if self.host.close() and self.worker.close(timeout=5):
                self.closed.set()
            else:
                self.close_error = 'Chưa xác nhận đóng sạch tác vụ. Kiểm tra trạng thái và thử đóng lại; không khẳng định đã giải phóng tài nguyên.'
                logging.getLogger(__name__).error('Desktop service did not finish shutdown; no cleanup success claimed')
        threading.Thread(target=finish, name='desktop-close', daemon=True).start()


def run(runtime_dir, *, port=0, tshark=None):
    configure_display()
    root = tk.Tk()
    host = LocalRuntime(runtime_dir, port=port, tshark=tshark)
    try:
        Desktop(root, host)
        root.mainloop()
    finally:
        host.close()
