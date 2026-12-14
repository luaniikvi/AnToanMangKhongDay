"""Eight native SOC workspaces over the unchanged loopback API."""

import json
from html import escape
from pathlib import Path
from PySide6.QtCore import Qt,QTimer
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (QWidget,QVBoxLayout,QHBoxLayout,QLineEdit,QComboBox,QSpinBox,
    QDoubleSpinBox,QCheckBox,QTabWidget,QProgressBar,QLabel,QGridLayout)
from .design import Card,Metrics,DataTable,DropZone,Chart,Details,FittedImage,text,button,combo,field
from .qt_base import Page,row,technical,select_value,choose_file,save_file,confirm
from .inspection import inspect, label, evaluation_html
from .presentation import present_analysis,comparison_label,number,CLASSES,CLASS_COMPACT,CLASS_FULL,CLASS_DESCRIPTIONS,MODES,cell

ROOT=Path(__file__).resolve().parents[1]
EXAMPLE=ROOT/'work/demo-offline/02-Doi-chieu/06-nhan-goc.csv'
MODES_OPTIONS=[('Tất cả nguồn',None),('File Offline','offline'),('Phát lại','replay'),('Thu trực tiếp','live')]
SEVERITIES=[('Thấp','low'),('Trung bình','medium'),('Cao','high')]


class Dashboard(Page):
    def __init__(self,app):
        super().__init__(app,'dashboard','Kiểm tra dữ liệu Wi-Fi','AI tìm dấu hiệu bất thường trong dữ liệu Wi-Fi. Mở ứng dụng sẽ không tự thu dữ liệu từ mạng của bạn.')
        start=Card('Bạn muốn bắt đầu từ đâu?')
        self.example=button('Thử với file mẫu',self.try_example,'play','primary')
        self.example.setVisible(EXAMPLE.is_file())
        start.box.addWidget(text('Lần đầu sử dụng? Thử file mẫu có sẵn đáp án để xem AI phân loại đúng và bỏ sót những dòng nào.'
                                 if EXAMPLE.is_file() else 'Chọn bảng dữ liệu AWID hoặc bản ghi Wi-Fi của bạn.','muted',True))
        start.box.addLayout(row(self.example,button('Chọn file của tôi',self.open_file,'folder'),
                                button('Giám sát trực tiếp',lambda:app.navigate('live'),'live')))
        self.box.addWidget(start)
        self.saved_title=text('Kết quả đã lưu','section')
        self.saved_note=text('Số liệu dưới đây gộp các lần phân tích, kể cả file mẫu đã chạy. Chúng không cho biết Wi-Fi hiện tại có bị tấn công hay không.','muted',True)
        self.box.addWidget(self.saved_title)
        self.box.addWidget(self.saved_note)
        self.welcome=Card('Cách đọc kết quả')
        self.welcome.box.addWidget(text('1.  Mỗi dòng là một mẫu dữ liệu Wi-Fi. AI sẽ thử phân loại từng dòng.',None,True))
        self.welcome.box.addWidget(text('2.  Nếu file có đáp án, ứng dụng sẽ chỉ ra những dòng AI đoán sai hoặc bỏ sót.',None,True))
        self.welcome.box.addWidget(text('3.  Nhấp đúp một dòng để xem giải thích. Cần kiểm tra thêm trước khi kết luận có tấn công.',None,True))
        self.box.addWidget(self.welcome)
        self.welcome.hide()
        self.metrics=Metrics(['Mẫu đã phân tích','Lần hoàn tất','AI đánh dấu','Cảnh báo cần xem'],
            notes=['Dòng dữ liệu hoặc gói tin','Gồm cả các lần chạy lại','Số mẫu có dấu hiệu lạ','Có thể gộp nhiều mẫu'])
        self.box.addWidget(self.metrics)
        timeline=Card('Hoạt động phân tích','Số mẫu theo thời điểm hoàn tất phiên · tối đa 300 phiên')
        self.timeline=Chart('bars','Chưa có phiên phân tích hoàn tất.\nBắt đầu bằng một file PCAP hoặc CSV của bạn.')
        classes=Card('Phân bố dự đoán','Tổng hợp từ kết quả đã lưu, tách biệt với xác nhận tấn công')
        self.classes=Chart('donut','Chưa có dữ liệu phân loại');classes.box.addWidget(self.classes)
        self.classes.setToolTip('\n\n'.join(CLASS_FULL[key]+': '+value for key,value in CLASS_DESCRIPTIONS.items()))
        graphs=QTabWidget();graphs.addTab(self.timeline,'Mẫu theo phiên')
        self.rate=Chart(empty='Chưa có số đo gói/giây. Số đo chỉ xuất hiện khi Live hoặc Replay hoạt động.')
        graphs.addTab(self.rate,'Lưu lượng quan sát');timeline.box.addWidget(graphs)
        self.rate_points=[];self.rate_labels=[];self.rate_key=None
        self.add_split(timeline,classes)
        self.graphs=self.splits[-1]
        jobs=Card('Phiên gần đây');self.jobs=DataTable([('filename','Nguồn dữ liệu'),('mode','Nguồn'),('status','Trạng thái'),('summary.samples','Số mẫu')],height=240);jobs.box.addWidget(self.jobs)
        self.jobs.table.doubleClicked.connect(lambda:self.open_job(self.jobs.current()))
        jobs.box.addWidget(button('Mở phiên đã chọn',lambda:self.open_job(self.jobs.current()),'analysis'))
        alerts=Card('Cảnh báo gần đây');self.alerts=DataTable([('title','Sự kiện'),('filename','Dữ liệu'),('severity','Mức độ'),('status','Xử lý')],empty='Chưa có cảnh báo cần xem.',height=240);alerts.box.addWidget(self.alerts)
        alerts.box.addWidget(button('Xem tất cả cảnh báo',lambda:app.navigate('alerts'),'chevron'))
        recent=self.add_split(jobs,alerts)
        self.saved_widgets=(self.saved_title,self.saved_note,self.metrics,recent)
        for widget in (*self.saved_widgets,self.graphs):widget.hide()
        self.finish()
    def try_example(self):
        self.app.navigate('analysis')
        self.app.pages['analysis'].try_example()
    def open_file(self):
        self.app.navigate('analysis')
        self.app.pages['analysis'].choose()
    def refresh(self):
        self.request('refresh',lambda:(self.app.api.get('/api/dashboard/stats'),self.app.api.get('/api/analysis/jobs',limit=6),self.app.api.get('/api/alerts',limit=6)))
    def received(self,result):
        stats,jobs,alerts=result;self.metrics.set([stats.get(k) for k in ('samples','completed_sessions','threat_predictions','alerts_requiring_attention')])
        has_data=bool(jobs['items'] or alerts['items'] or stats.get('completed_sessions') or stats.get('current_stream'))
        for widget in self.saved_widgets:widget.setVisible(has_data)
        self.welcome.setVisible(not has_data)
        self.graphs.setVisible(bool(stats.get('completed_sessions') or stats.get('current_stream')))
        points=stats.get('timeline') or [];self.timeline.set([x['samples'] for x in points],[x['timestamp'] or '' for x in points])
        counts=stats.get('class_counts') or {};self.classes.set([counts.get(k,0) for k in CLASSES],[CLASS_COMPACT[key] for key in CLASSES])
        self.jobs.set(jobs['items']);self.alerts.set(alerts['items'])
        current=stats.get('current_stream') or {};key=(current.get('session_id'),current.get('rate_sampled_at'))
        if current.get('packet_rate') is not None and key!=self.rate_key:
            if self.rate_key and self.rate_key[0]!=key[0]:self.rate_points=[];self.rate_labels=[]
            self.rate_key=key;self.rate_points=(self.rate_points+[current['packet_rate']])[-120:];self.rate_labels=(self.rate_labels+[current.get('rate_sampled_at') or ''])[-120:]
            self.rate.set(self.rate_points,self.rate_labels)
    def open_job(self,job):
        if job:self.app.pages['analysis'].choose_job(job['id']);self.app.navigate('analysis')


class Analysis(Page):
    def __init__(self,app):
        super().__init__(app,'analysis','Phân tích file','Chọn một file rồi bấm Bắt đầu phân tích. Ứng dụng chỉ đọc dữ liệu trên máy của bạn.')
        self.job_id=None;self.job=None;self.offset=0;self.total=0;self.job_offset=0;self.path=None;self.uploading=False
        source=Card('1. Chọn dữ liệu');self.drop=DropZone();self.drop.dropped.connect(self.set_file);source.box.addWidget(self.drop)
        self.pick=button('Chọn file từ máy',self.choose,'folder')
        self.example=button('Dùng file mẫu',self.try_example,'analysis')
        self.example.setVisible(EXAMPLE.is_file())
        source.box.addLayout(row(self.pick,self.example))
        self.path_label=text('Chưa chọn file','muted',True);source.box.addWidget(self.path_label)
        self.layout=combo([('CSV AWID 2 · 154 hoặc 155 cột','awid'),('CSV đã chuẩn bị · 75 cột đầu vào','features')]);source.box.addWidget(self.layout)
        self.layout.hide()
        self.start_button=button('Bắt đầu phân tích',self.analyze,'play','primary');self.cancel_button=button('Hủy tác vụ',self.cancel,'stop');self.start_button.setEnabled(False);self.cancel_button.setEnabled(False)
        source.box.addLayout(row(self.start_button,self.cancel_button))
        self.progress=QProgressBar();self.progress.setTextVisible(False);self.progress.setRange(0,100);source.box.addWidget(self.progress)
        result=Card('2. Đọc kết quả');self.result_card=result
        self.phase=text('CHƯA CHỌN FILE','eyebrow');self.heading=text('Bạn cần loại file nào?','section',True);self.message=text('Chọn bảng dữ liệu Wi-Fi AWID (.csv) hoặc bản ghi gói tin Wi-Fi (.pcap, .pcapng).',None,True)
        result.box.addWidget(self.phase);result.box.addWidget(self.heading);result.box.addWidget(self.message)
        self.label_check=text('',None,True)
        self.label_check.setObjectName('inset')
        self.label_check.setMargin(9)
        result.box.addWidget(self.label_check)
        self.summary=text('','muted',True);result.box.addWidget(self.summary)
        self.notices=text('Không có file? Bấm Dùng file mẫu để thử.' if EXAMPLE.is_file() else 'Bảng tính thông thường không chứa đủ dữ liệu Wi-Fi.','muted',True);result.box.addWidget(self.notices)
        self.review_button=button('Xem từng dòng',self.review,'analysis','primary')
        result.box.addWidget(self.review_button)
        self.report_button=button('Tạo báo cáo',self.report,'reports');self.report_button.setEnabled(False);result.box.addWidget(self.report_button)
        self.wireless_button=button('Xem gói tin và điểm phát Wi-Fi',self.show_wireless,'live')
        result.box.addWidget(self.wireless_button)
        self.add_split(source,result).setSizes([440,560])
        self.metrics=Metrics(['Đã đọc','Bình thường','AI đánh dấu','Thiếu dữ liệu'],
            notes=['Dòng dữ liệu hoặc gói tin','Theo dự đoán của AI','Số mẫu cần kiểm tra','AI chưa thể phân loại'])
        self.box.addWidget(self.metrics)
        self.tabs=QTabWidget();self.box.addWidget(self.tabs)
        details=QWidget();detail_box=QVBoxLayout(details);detail_box.setContentsMargins(0,16,0,0)
        self.comparison=combo([('Tất cả mẫu',None),('AI đoán đúng','correct'),('AI đoán sai','wrong'),('Báo nhầm · FP','fp'),('Bỏ sót · FN','fn'),('Flooding → Normal','flood_miss')])
        choices=[(key.title(),i) for i,key in enumerate(CLASSES)]
        self.truth=combo([('Nhãn gốc',None)]+choices)
        self.predicted=combo([('Nhãn AI',None)]+choices)
        self.criteria={}
        detail_box.addLayout(row(self.comparison,self.truth,self.predicted,button('Lọc mẫu',self.filter_rows,'filter')))
        self.row_hint=text('','muted',True)
        detail_box.addWidget(self.row_hint)
        self.records=DataTable([('source_row','Dòng / gói'),('truth','Nhãn gốc'),('predicted_label','AI dự đoán'),('verdict','Đối chiếu'),('prediction_score','Điểm AI'),('status','Chất lượng'),('mode','Nguồn')],empty='Không có dòng phù hợp trong phần đã lưu. Thử bỏ bớt điều kiện lọc.',height=260);detail_box.addWidget(self.records)
        self.records.table.doubleClicked.connect(lambda:inspect(self,self.records.current()))
        detail_box.addWidget(button('Vì sao AI chọn kết quả này?',lambda:inspect(self,self.records.current()),'model'))
        self.pager(detail_box,self.page);self.tabs.addTab(details,'Chi tiết kết quả')
        from PySide6.QtWidgets import QTextBrowser
        self.evaluation=QTextBrowser()
        self.evaluation.setOpenLinks(False)
        self.evaluation.setMinimumHeight(330)
        self.evaluation_content=None
        self.evaluation.setReadOnly(True)
        self.evaluation.setPlaceholderText('Chọn phiên CSV có nhãn để xem sai số.')
        self.tabs.addTab(self.evaluation,'Sai số AI')
        history=QWidget();history_box=QVBoxLayout(history);self.jobs=DataTable([('filename','File'),('mode','Nguồn'),('status','Trạng thái'),('summary.samples','Số mẫu')]);history_box.addWidget(self.jobs)
        self.jobs.selected.connect(lambda r:self.choose_job(r['id']) if r['id']!=self.job_id else None)
        self.job_paging=text('','muted');history_box.addWidget(self.job_paging);history_box.addLayout(row(button('Trước',lambda:self.job_page(-1)),button('Sau',lambda:self.job_page(1)),button('Xóa phiên',self.delete,'trash','danger')));self.tabs.addTab(history,'Các lần phân tích')
        self.info=Details(250);self.tabs.addTab(self.info,'Thông tin kỹ thuật')
        self.set_result_controls(False)
        self.tabs.hide()
        self.finish()
    def set_result_controls(self,complete,labeled=False):
        if not complete:
            self.label_check.clear()
            self.label_check.hide()
        for control in (self.review_button,self.report_button,self.wireless_button,self.metrics):
            control.setVisible(complete)
        self.comparison.setVisible(labeled)
        self.truth.setVisible(labeled)
        self.records.table.setColumnHidden(1,not labeled)
        self.records.table.setColumnHidden(3,not labeled)
        self.records.table.setColumnHidden(6,labeled)
        self.tabs.setTabVisible(0,complete)
        self.tabs.setTabVisible(1,labeled)
        self.tabs.setTabVisible(3,bool(self.job))
        hint='File không có nhãn gốc nên chưa biết AI đoán đúng hay sai.'
        if labeled:
            hint=('File đánh dấu các dòng này là tấn công nhưng AI xếp vào nhóm bình thường.'
                  if self.criteria.get('comparison') in ('fn','flood_miss') else
                  'Nhãn gốc là đáp án trong file. So với cột AI dự đoán để tìm dòng sai.')
        self.row_hint.setText(hint+' Nhấp đúp một dòng để xem giải thích.')
    def try_example(self):
        if not EXAMPLE.is_file():
            self.app.error(ValueError('Không tìm thấy file mẫu trên máy. Hãy chọn file của bạn.'))
            return
        self.set_file(EXAMPLE)
    def review(self):
        if not self.job or self.job_id!=self.job['id']:return
        view=present_analysis(self.job)
        self.records.search.clear()
        self.comparison.setCurrentIndex(self.comparison.findData(view.comparison) if view.comparison else 0)
        self.truth.setCurrentIndex(0)
        self.predicted.setCurrentIndex(self.predicted.findData(view.predicted_class) if view.predicted_class is not None else 0)
        self.tabs.setCurrentIndex(0)
        self.filter_rows()
        self.verticalScrollBar().setValue(self.verticalScrollBar().maximum())
    def choose(self):
        path=choose_file(self)
        if path:self.set_file(path)
    def set_file(self,path):
        if self.uploading or (self.job and self.job['status'] in ('running','queued')):
            self.app.notify('Hãy chờ lần phân tích hiện tại hoàn tất hoặc bấm Hủy tác vụ.')
            return
        p=Path(path)
        if not p.is_file() or p.suffix.lower() not in ('.csv','.pcap','.pcapng'):self.app.error(ValueError('Chọn một file CSV, PCAP hoặc PCAPNG hợp lệ.'));return
        self.job=self.job_id=None
        self.set_result_controls(False)
        self.records.set([])
        self.records.search.clear()
        self.info.clear()
        self.evaluation.clear()
        self.progress.setRange(0,100)
        self.progress.setValue(0)
        self.verticalScrollBar().setValue(0)
        demo=p==EXAMPLE
        self.phase.setText('FILE MẪU · AWID 2' if demo else 'ĐÃ CHỌN FILE')
        self.heading.setStyleSheet('')
        self.heading.setText('Thử xem AI có đoán đúng không' if demo else 'Sẵn sàng phân tích')
        self.message.setText('File mẫu chứa dữ liệu Wi-Fi đã ghi và có đáp án. AI chỉ đọc thông tin gói tin. Ứng dụng dùng đáp án để kiểm tra kết quả sau đó.' if demo else
                             'Kết quả sẽ cho biết có bao nhiêu dòng hoặc gói tin được AI đánh dấu để bạn kiểm tra.')
        self.summary.setText('Bấm Bắt đầu phân tích để chạy trên file đã chọn.')
        self.notices.setText('Lần thử sẽ được lưu vào lịch sử với tên có chữ “Mẫu”. Ứng dụng không thu Wi-Fi hiện tại.' if demo else '')
        self.layout.setCurrentIndex(0)
        self.path=p;self.path_label.setText(f'{p.name}\n{p.stat().st_size/1048576:.2f} MiB · lưu trên máy');self.path_label.setToolTip(str(p))
        self.layout.setVisible(p.suffix.lower()=='.csv' and not demo)
        self.drop.caption.setText('Đã chọn file mẫu' if demo else 'Đã chọn dữ liệu')
        self.drop.subtitle.setText('Có nhãn gốc để đối chiếu' if demo else 'Kéo thả file khác vào đây để đổi')
        self.start_button.setEnabled(True)
    def analyze(self):
        if not self.path or self.uploading:return
        if not self.app.ready:
            self.app.notify('Ứng dụng đang khởi động. Hãy bấm lại khi AI sẵn sàng.')
            return
        kind='csv' if self.path.suffix.lower()=='.csv' else 'pcap';path=self.path
        params={'filename':'Mẫu AWID - '+path.name if path==EXAMPLE else path.name}
        if kind=='csv':params['csv_layout']=self.layout.currentData()
        limit=self.app.limits.get('csv_upload_bytes' if kind=='csv' else 'capture_upload_bytes',32*1048576 if kind=='csv' else 64*1048576)
        try:
            size=path.stat().st_size
        except OSError:
            self.app.error(ValueError('Không còn đọc được file đã chọn. Kiểm tra vị trí file rồi chọn lại.'))
            return
        if size>limit:self.app.error(ValueError(f'File vượt giới hạn {limit/1048576:.0f} MiB. Hãy chọn file nhỏ hơn.'));return
        self.evaluation.clear()
        self.uploading=True;self.job=None;self.job_id=None;self.records.set([]);self.metrics.set([None]*4)
        self.set_result_controls(False)
        self.summary.clear()
        self.notices.clear()
        self.report_button.setEnabled(False);self.heading.setText('Đang chuẩn bị phân tích…');self.message.setText(path.name)
        self.start_button.setEnabled(False);self.phase.setText('ĐANG MỞ FILE');self.progress.setRange(0,0)
        def uploaded(value):self.uploading=False;self.choose_job(value['id'])
        def failed(exc):
            self.heading.setText('Chưa phân tích được file')
            self.summary.setText('Kiểm tra thông báo lỗi rồi chọn lại file hoặc thử file mẫu.')
            self.uploading=False;self.start_button.setEnabled(True);self.progress.setRange(0,100);self.progress.setValue(0);self.phase.setText('KHÔNG THỂ MỞ FILE');self.app.error(exc)
        if not self.app.work('analysis:upload',lambda:self.app.api.request('POST','/api/analyze/'+kind,params=params,upload=path,max_upload=limit),uploaded,failed):
            failed(ValueError('Ứng dụng đang bận. Vui lòng thử lại.'))
    def show_wireless(self):
        if not self.job or self.job['id']!=self.job_id or self.job['status']!='complete':
            self.app.error(ValueError('Chọn phiên đã hoàn tất trong Các lần phân tích.'))
            return
        from .wireless import WirelessDialog
        dialog=WirelessDialog(self,self.job)
        dialog.exec()
        dialog.deleteLater()
    def filter_rows(self):
        self.criteria=dict(comparison=self.comparison.currentData(),expected_class_id=self.truth.currentData(),class_id=self.predicted.currentData())
        self.records.set([])
        self.offset=0
        self.refresh()
    def choose_job(self,key):
        if self.uploading:return
        self.job_id=key
        self.job=None
        self.set_result_controls(False)
        self.records.search.clear()
        self.records.set([])
        self.evaluation.clear()
        for control in (self.comparison,self.truth,self.predicted):control.setCurrentIndex(0)
        self.filter_rows()
    def refresh(self):
        key,offset=self.job_id,self.offset;job_offset=self.job_offset
        criteria=self.criteria.copy()
        def load():return (self.app.api.get('/api/analysis/jobs',limit=self.app.page_size,offset=job_offset),self.app.api.get('/api/analysis/jobs/'+key) if key else None,self.app.api.get('/api/detections',job_id=key,include_provisional='true',limit=self.app.page_size,offset=offset,**criteria) if key else None)
        self.request('refresh',load,lambda value:self.received(value) if (key,offset,criteria,job_offset)==(self.job_id,self.offset,self.criteria,self.job_offset) else None)
    def received(self,value):
        jobs,job,records=value;self.jobs.set(jobs['items']);self.job_total=jobs['total'];self.job_paging.setText(f'{self.job_offset+1 if self.job_total else 0}–{min(self.job_offset+self.app.page_size,self.job_total)} / {self.job_total} phiên')
        self.tabs.setVisible(bool(job or self.job_total))
        if not job:return
        previous=self.job
        self.job=job;view=present_analysis(job);self.phase.setText(view.phase.upper()+' · '+view.source[:60]);self.phase.setToolTip(view.source);self.heading.setText(view.heading);self.heading.setStyleSheet(f"color:{self.app.colors.get(view.tone,self.app.colors['accent'])}")
        self.set_result_controls(view.can_report,view.can_report and bool(job['summary'].get('metrics')))
        self.review_button.setText(view.action)
        if view.can_report and (not previous or previous['status']!='complete'):
            self.tabs.setCurrentIndex(0)
            if self.app.page=='analysis' and self.viewport().width()<920:
                QTimer.singleShot(0,lambda:self.ensureWidgetVisible(self.result_card))
        self.message.setText(view.message)
        if view.label_check:
            title, *lines = view.label_check.splitlines()
            self.label_check.setText('<br>'.join([f'<b>{escape(title)}</b>', *map(escape, lines)]))
        else:
            self.label_check.clear()
        self.label_check.setVisible(bool(view.label_check))
        self.summary.setText(view.guidance)
        self.notices.setText('\n'.join(view.notices));self.metrics.set(view.metrics);self.report_button.setEnabled(view.can_report)
        summary=evaluation_html(job,self.app.colors)
        if summary!=self.evaluation_content or self.evaluation.document().isEmpty():
            self.evaluation.setHtml(summary)
            self.evaluation_content=summary
        names=tuple(CLASSES.values())
        self.records.set([dict(item,truth=names[item['expected_class_id']] if item.get('expected_class_id') is not None else '—',
                               verdict=comparison_label(item)) for item in records['items']])
        self.total=records['total'];self.page_info(records);self.info.set(job)
        busy=job['status'] in ('running','queued');self.cancel_button.setEnabled(busy);self.start_button.setEnabled(bool(self.path) and not busy)
        self.progress.setRange(0,0 if busy and view.progress is None else 100)
        if view.progress is not None:self.progress.setValue(round(view.progress))
    def page(self,step):self.offset=max(0,self.offset+step*self.app.page_size);self.refresh()
    def job_page(self,step):self.job_offset=max(0,self.job_offset+step*self.app.page_size);self.refresh()
    def cancel(self):
        if self.job_id:self.request('cancel',lambda:self.app.api.request('POST','/api/analysis/jobs/'+self.job_id+'/cancel',{}),lambda _:self.refresh())
    def delete(self):
        key=self.job_id
        if key and confirm(self,'Xóa phiên','Xóa phiên được chọn và dữ liệu liên quan còn lưu?',True):
            self.request('delete',lambda:self.app.api.request('DELETE','/api/analysis/jobs/'+key),lambda _:self.clear_job())
    def clear_job(self):
        self.evaluation.clear()
        self.job_id=None;self.job=None;self.records.set([]);self.metrics.set([None]*4);self.report_button.setEnabled(False)
        self.set_result_controls(False)
        self.heading.setText('Bắt đầu với một file của bạn');self.phase.setText('SẴN SÀNG');self.message.setText('Chọn một file hoặc mở phiên đã lưu.');self.summary.clear();self.notices.clear();self.info.clear();self.progress.setRange(0,100);self.progress.setValue(0);self.cancel_button.setEnabled(False);self.start_button.setEnabled(bool(self.path));self.refresh()
    def report(self):
        if self.job and present_analysis(self.job).can_report:self.app.pages['reports'].select_job(self.job_id);self.app.navigate('reports')


class Monitoring(Page):
    def __init__(self,app):
        super().__init__(app,'live','Giám sát Wi-Fi','Để xem mạng hiện tại, bấm Đọc mạng & thiết bị trước. Cần card hỗ trợ thu khung Wi-Fi và quyền giám sát. Nếu đã có file, chọn Phân tích file ở bên trái.')
        self.interfaces={};self.sources={};self.states={};self.points=[];self.rate_key=None
        self.tabs=QTabWidget();self.box.addWidget(self.tabs)
        live=Card('Thu trực tiếp từ thiết bị','Đọc danh sách thiết bị, chọn mạng bạn được phép giám sát, rồi chọn card thu. Chế độ thu khung Wi-Fi (Monitor Mode) có thể làm card mất kết nối.')
        live.box.addWidget(button('Đọc mạng && thiết bị',self.discover,'refresh'))
        self.network=combo([]);self.interface=combo([]);self.bssid=QLineEdit();self.bssid.setPlaceholderText('aa:bb:cc:dd:ee:ff');self.frequency=QLineEdit();self.frequency.setPlaceholderText('Tùy chọn · chỉ đối chiếu kênh')
        self.duration=QSpinBox();self.duration.setRange(1,600);self.duration.setValue(60)
        a=QHBoxLayout();field(a,'Mạng đang kết nối',self.network);field(a,'Thiết bị thu',self.interface);live.box.addLayout(a)
        b=QHBoxLayout();field(b,'Địa chỉ điểm phát (BSSID)',self.bssid);field(b,'Tần số (MHz)',self.frequency);field(b,'Thời gian thu (giây)',self.duration);live.box.addLayout(b)
        self.monitor=QCheckBox('Yêu cầu Monitor Mode');self.monitor.setChecked(True);self.record=QCheckBox('Lưu bản ghi để phát lại');live.box.addLayout(row(self.monitor,self.record))
        self.authorized=QCheckBox('Tôi được phép giám sát thụ động mạng đã chọn');self.ack=QCheckBox('Tôi hiểu adapter có thể mất kết nối và cần khôi phục sau khi dừng');live.box.addWidget(self.authorized);live.box.addWidget(self.ack)
        self.bssid.textChanged.connect(lambda:self.authorized.setChecked(False));self.interface.currentIndexChanged.connect(self.probe)
        self.network.currentIndexChanged.connect(self.network_changed)
        self.live_start=button('Bắt đầu giám sát',self.start_live,'play','primary');self.live_stop=button('Dừng giám sát',lambda:self.stop('live'),'stop');self.live_stop.setEnabled(False)
        live.box.addLayout(row(self.live_start,self.live_stop))
        self.diagnostic=text('Chưa đọc thiết bị. Chọn Đọc mạng & thiết bị để kiểm tra khả năng thu.','muted',True);live.box.addWidget(self.diagnostic);self.hardware=technical(live.box,'Bằng chứng chẩn đoán')
        self.tabs.addTab(live,'Thu trực tiếp · LIVE')
        replay=Card('Phát lại dữ liệu','Chọn một bản ghi Wi-Fi có sẵn và tốc độ phát. Thời gian gói tin lấy từ bản ghi. Khi phát lại, ứng dụng không thu Wi-Fi hiện tại.')
        self.source=combo([]);self.speed=combo([(f'{x}×',float(x)) for x in (0.25,0.5,1,2,4,8,16)]);select_value(self.speed,1.)
        replay.box.addLayout(row(self.source,self.speed));replay.box.addLayout(row(button('Thêm capture',self.add_source,'upload'),button('Bắt đầu phát lại',self.start_replay,'play','primary'),button('Dừng phát lại',lambda:self.stop('replay'),'stop'),button('Xóa nguồn',self.remove_source,'trash','danger')))
        self.tabs.addTab(replay,'Phát lại · REPLAY')
        status=Card('Trạng thái phiên');self.status=text('Chưa có phiên hoạt động','muted',True);status.box.addWidget(self.status);self.details=technical(status.box,'Trạng thái kỹ thuật')
        rate=Card('Lưu lượng quan sát','Số đo thật · tối đa 120 điểm');self.chart=Chart(empty='Chưa có số đo gói/giây');rate.box.addWidget(self.chart)
        self.add_split(status,rate);self.finish()
    def discover(self):self.request('discover',lambda:(self.app.api.get('/api/interfaces',refresh='true'),self.app.api.get('/api/wifi/connection')),self.discovery)
    def discovery(self,value):
        interfaces,networks=value;self.interface.blockSignals(True);self.interface.clear();self.interface.addItem('Chọn thiết bị',None)
        for item in interfaces['items']:self.interface.addItem(item['description'],item)
        self.interface.blockSignals(False);self.network.clear();self.network.addItem('Chọn mạng',None)
        for item in networks.get('items',[]):self.network.addItem(f"{item['ssid']} · {item['interface_description']}",item)
        self.diagnostic.setText(networks.get('message') or 'Chọn thiết bị để xem khả năng thu.');self.hardware.set(value)
    def network_changed(self):
        network=self.network.currentData()
        if network:self.bssid.setText(network['bssid'])
        self.authorized.setChecked(False)
    def probe(self):
        self.ack.setChecked(False)
        self.authorized.setChecked(False)
        item=self.interface.currentData()
        self.hardware.clear()
        self.diagnostic.setText('Đang kiểm tra thiết bị…' if item else 'Chọn thiết bị để kiểm tra.')
        if item:
            key=item['id']
            self.request('probe-'+key,lambda:self.app.api.get('/api/interfaces/'+key+'/capabilities',refresh='true'),
                         lambda value:self.capabilities(value) if (self.interface.currentData() or {}).get('id')==key else None)
    def capabilities(self,value):
        blockers=value.get('blockers') or []
        links=', '.join(value.get('supported_link_types_current_mode') or []) or 'chưa rõ'
        description=[f"Chế độ {value.get('current_mode') or 'chưa rõ'} · Kênh {value.get('current_channel') or '—'} · {links}"]
        for item in blockers:
            description.append('Card và driver hiện không báo hỗ trợ monitor mode. Kiểm tra adapter Wi-Fi tương thích.'
                               if item['code']=='monitor_unsupported' else item['message'])
        if not blockers:
            description.append('Chỉ khung 802.11 thực sự thu được mới xác nhận đường thu.')
        self.diagnostic.setText('\n'.join(description))
        self.hardware.set(value)
    def start_live(self):
        try:
            from backend.app.api.schemas import CaptureStart
            item=self.interface.currentData()
            if not item:raise ValueError('Chọn thiết bị thu Wi-Fi.')
            body=CaptureStart(interface_id=item['id'],network_bssid=self.bssid.text().strip(),authorized=self.authorized.isChecked(),monitor_mode_ack=self.ack.isChecked(),monitor_mode=self.monitor.isChecked(),record_capture=self.record.isChecked(),frequency_mhz=int(self.frequency.text()) if self.frequency.text().strip() else None,duration_seconds=self.duration.value()).model_dump()
        except Exception as exc:self.app.error(exc);return
        self.request('start',lambda:self.app.api.request('POST','/api/capture/start',body),lambda _:self.refresh())
    def stop(self,mode):
        state=self.states.get(mode) or {}
        if state.get('active'):self.request('stop',lambda:self.app.api.request('POST','/api/'+('capture' if mode=='live' else 'replay')+'/stop',{'session_id':state['session_id']}),lambda _:self.refresh())
    def add_source(self):
        path=choose_file(self,'Thêm nguồn phát lại',True)
        if path:self.upload_source(path)
    def upload_source(self,path):self.request('source',lambda:self.app.api.request('POST','/api/replay/sources',params={'filename':Path(path).name},upload=path,max_upload=self.app.limits.get('capture_upload_bytes')),lambda _:self.refresh())
    def start_replay(self):
        source=self.source.currentData()
        if not source:self.app.error(ValueError('Chọn một nguồn capture để phát lại.'));return
        body={'source_id':source['id'],'speed':self.speed.currentData()}
        self.request('start_replay',lambda:self.app.api.request('POST','/api/replay/start',body),lambda _:self.refresh())
    def remove_source(self):
        source=self.source.currentData()
        if source and confirm(self,'Xóa nguồn','Xóa bản capture đang lưu trong ứng dụng?',True):self.request('remove',lambda:self.app.api.request('DELETE','/api/replay/sources/'+source['id']),lambda _:self.refresh())
    def refresh(self):self.request('refresh',lambda:(self.app.api.get('/api/capture/status'),self.app.api.get('/api/replay/status'),self.app.api.get('/api/replay/sources',limit=100)))
    def received(self,value):
        live,replay,sources=value;self.states={'live':live,'replay':replay};old=(self.source.currentData() or {}).get('id');self.source.clear()
        for item in sources['items']:self.source.addItem(item['filename'],item)
        for i in range(self.source.count()):
            if self.source.itemData(i)['id']==old:self.source.setCurrentIndex(i)
        lines=[]
        for name,state in self.states.items():
            rate=state.get('packet_rate');lines.append(f"{name.upper()} · {cell('status',state['status'])}\n{number(state.get('processed_samples',0))} mẫu · {'chưa có số đo' if rate is None else f'{rate:.2f} gói/giây'}")
            if name=='live':lines.append('Đường thu 802.11: '+('đã xác minh' if state.get('capture_verified') else 'chưa xác minh'))
            if state.get('last_prediction'):
                p=state['last_prediction']
                score=cell('prediction_score',p.get('prediction_score'))
                lines.append(f"Khung {p['source_row']} · {label(p.get('class_id'))} · điểm {score} · {cell('status',p['status'])}"
                             + (' · tạm thời' if p.get('results_provisional') else ''))
            if state.get('error'):lines.append(state['error']['message'])
            if state.get('adapter_restoration'):lines.append('Khôi phục: '+state['adapter_restoration']['status'])
        self.status.setText('\n\n'.join(lines));self.details.set(self.states);self.live_stop.setEnabled(live['active']);self.live_start.setEnabled(not live['active'] and not replay['active'])
        current=live if live['active'] else replay if replay['active'] else None
        if current and current.get('packet_rate') is not None:
            key=(current['session_id'],current.get('rate_sampled_at'))
            if key!=self.rate_key:
                if self.rate_key and self.rate_key[0]!=key[0]:self.points=[]
                self.rate_key=key;self.points=(self.points+[current['packet_rate']])[-120:];self.chart.set(self.points)


class History(Page):
    def __init__(self,app):
        super().__init__(app,'history','Lịch sử kết quả','Nhập tên file để tìm lại kết quả. Nhấp đúp một dòng để đọc giải thích. Bạn có thể để trống các ô thời gian.')
        self.offset=0;self.filters={};self.filenames={}
        card=Card();self.query=QLineEdit();self.query.setPlaceholderText('Tìm tên file, nhãn hoặc mã phiên…');self.query.setMaxLength(128)
        self.mode=combo(MODES_OPTIONS);self.category=combo([('Tất cả nhóm',None)]+[(CLASSES[key],index) for index,key in enumerate(CLASSES)]);self.quality=combo([('Tất cả chất lượng',None),('Đã phân loại','predicted'),('Cần kiểm tra thêm','low_confidence'),('Chưa đủ thông tin','insufficient_data')])
        self.category.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon);self.category.setMinimumContentsLength(10)
        self.category.view().setMinimumWidth(180);self.category.setToolTip('\n'.join(CLASS_FULL[key] for key in CLASS_DESCRIPTIONS))
        card.box.addLayout(row(self.query,self.mode,self.category,self.quality));self.debounce(self.query,self.apply)
        self.from_time=QLineEdit();self.from_time.setPlaceholderText('Từ · ISO 8601 có múi giờ');self.to_time=QLineEdit();self.to_time.setPlaceholderText('Đến · ISO 8601 có múi giờ')
        self.order=combo([('Mới nhất',False),('Cũ nhất',True)]);card.box.addLayout(row(self.from_time,self.to_time,self.order,button('Áp dụng bộ lọc',self.apply,'filter')))
        self.table=DataTable([('filename','Tên file'),('source_row','Dòng / gói'),('mode','Nguồn'),('predicted_label','AI dự đoán'),('prediction_score','Điểm AI'),('status','Chất lượng')],empty='Chưa có kết quả phù hợp với bộ lọc.',height=330);card.box.addWidget(self.table);self.pager(card.box,self.page);self.box.addWidget(card)
        review=Card('Đề nghị kiểm tra một dòng','Chọn một dòng, nhập tiêu đề và ghi chú để tạo một cảnh báo cần xem xét. Thao tác này không xác nhận đã xảy ra tấn công.')
        self.detail=technical(review.box,'Bằng chứng dòng đã chọn',180);self.table.selected.connect(self.detail.set)
        self.table.table.doubleClicked.connect(lambda:inspect(self,self.table.current()))
        review.box.addWidget(button('Giải thích AI và xem khung',lambda:inspect(self,self.table.current()),'model'))
        self.review_title=QLineEdit();self.review_title.setPlaceholderText('Tiêu đề cảnh báo');self.review_note=QLineEdit();self.review_note.setPlaceholderText('Bằng chứng và ghi chú bắt buộc');self.review_severity=combo(SEVERITIES)
        review.box.addLayout(row(self.review_title,self.review_severity));review.box.addWidget(self.review_note);review.box.addWidget(button('Tạo cảnh báo cần kiểm tra',self.create_review,'alerts'));self.box.addWidget(review);self.finish()
    def apply(self):
        self.offset=0;self.filters=dict(q=self.query.text(),mode=self.mode.currentData(),class_id=self.category.currentData(),status=self.quality.currentData(),from_time=self.from_time.text().strip(),to_time=self.to_time.text().strip(),ascending=str(self.order.currentData()).lower());self.refresh()
    def page(self,step):self.offset=max(0,self.offset+step*self.app.page_size);self.refresh()
    def refresh(self):
        params=dict(self.filters,offset=self.offset,limit=self.app.page_size)
        def load():
            value=self.app.api.get('/api/history',**params)
            for item in value['items']:
                key=item['job_id']
                if key not in self.filenames:
                    self.filenames[key]=self.app.api.get('/api/analysis/jobs/'+key)['filename']
                item['filename']=self.filenames[key]
            while len(self.filenames)>200:self.filenames.pop(next(iter(self.filenames)))
            return value
        self.request('refresh',load,lambda value:self.received(value) if params==dict(self.filters,offset=self.offset,limit=self.app.page_size) else None)
    def received(self,value):self.table.set(value['items']);self.page_info(value)
    def create_review(self):
        selected=self.table.current()
        if not selected:self.app.error(ValueError('Chọn một dòng kết quả để tạo cảnh báo.'));return
        body={'detection_id':selected['id'],'title':self.review_title.text().strip(),'note':self.review_note.text().strip(),'severity':self.review_severity.currentData()}
        self.request('review',lambda:self.app.api.request('POST','/api/alerts',body),lambda _:self.app.notify('Đã lưu. Mở trang Cảnh báo để xem lại.'))


class Alerts(Page):
    def __init__(self,app):
        super().__init__(app,'alerts','Cảnh báo','Một cảnh báo có thể gộp nhiều dòng AI đánh dấu. Chọn một cảnh báo để xem nguồn và cách kiểm tra. Số cảnh báo không phải số lần bị tấn công.')
        self.offset=0;self.filters={};self.current=None
        card=Card();self.query=QLineEdit();self.query.setPlaceholderText('Tìm sự kiện…');self.query.setMaxLength(128)
        self.mode=combo(MODES_OPTIONS);self.severity=combo([('Tất cả mức độ',None)]+SEVERITIES);self.lifecycle=combo([('Tất cả trạng thái',None),('Chưa xử lý','open'),('Đang xem xét','investigating'),('Đã xử lý','resolved')])
        card.box.addLayout(row(self.query,self.mode,self.severity,self.lifecycle,button('Lọc',self.apply,'filter')));self.debounce(self.query,self.apply)
        self.table=DataTable([('title','Sự kiện'),('filename','Dữ liệu'),('severity','Mức độ'),('status','Xử lý'),('sample_count','Số mẫu'),('mode','Nguồn'),('evidence_status','Bằng chứng')],empty='Chưa có cảnh báo phù hợp. Bạn có thể kiểm tra từng dự đoán trong Lịch sử kết quả.',height=310);card.box.addWidget(self.table);self.pager(card.box,self.page);self.box.addWidget(card)
        review=Card('Xử lý sự kiện');self.description=text('Chọn một cảnh báo để đọc bằng chứng.','muted',True);review.box.addWidget(self.description)
        self.description.setTextFormat(Qt.TextFormat.PlainText)
        self.next_status=combo([('Đang xem xét','investigating'),('Chưa xử lý','open'),('Đã xử lý','resolved')]);self.override=combo([('Theo policy','policy')]+SEVERITIES);review.box.addLayout(row(self.next_status,self.override))
        self.note=QLineEdit();self.note.setPlaceholderText('Ghi chú xử lý, tối đa 1.000 ký tự');self.note.setMaxLength(1000);review.box.addWidget(self.note);self.save_button=button('Lưu cập nhật',self.save,'check','primary');self.save_button.setEnabled(False);review.box.addWidget(self.save_button)
        self.detail=technical(review.box,'Bằng chứng & khuyến nghị',220);self.table.selected.connect(self.select);self.box.addWidget(review);self.finish()
    def apply(self):self.offset=0;self.filters=dict(q=self.query.text(),mode=self.mode.currentData(),severity=self.severity.currentData(),status=self.lifecycle.currentData());self.refresh()
    def page(self,step):self.offset=max(0,self.offset+step*self.app.page_size);self.refresh()
    def refresh(self):
        params=dict(self.filters,limit=self.app.page_size,offset=self.offset)
        self.request('refresh',lambda:self.app.api.get('/api/alerts',**params),lambda value:self.received(value) if params==dict(self.filters,limit=self.app.page_size,offset=self.offset) else None)
    def received(self,value):self.table.set(value['items']);self.page_info(value)
    def select(self,selected):self.request('detail',lambda:self.app.api.get('/api/alerts/'+selected['id']),self.selected)
    def selected(self,value):
        previous=self.current
        self.current=value
        self.save_button.setEnabled(True)
        source={'automatic_policy':'AI LightGBM · tổng hợp theo chính sách',
                'manual_review':'Người dùng tạo từ dự đoán AI'}.get(value.get('origin'),'Chưa rõ nguồn')
        score=cell('prediction_score',value.get('prediction_score'))
        self.description.setText(
            f"{cell('title',value['title'])} · {number(value['sample_count'])} mẫu · {MODES.get(value['mode'],value['mode'])} · {value.get('filename','—')}\n"
            f"{source} · {value.get('created_at','—')} · ID {value['id']}\n"
            f"Ưu tiên {cell('severity',value['severity'])} · điểm trung bình {score} · "
            f"dòng/khung {value.get('first_source_row','—')}–{value.get('last_source_row','—')} · {cell('evidence_status',value.get('evidence_status'))}\n"
            "Chưa xác minh tấn công. Điểm AI không đo nguy cơ bị tấn công. Đánh dấu đã xử lý chỉ cập nhật trạng thái.\n"
            + '\n'.join(value.get('recommendations',{}).get('actions',[])))
        self.detail.set(value)
        if not previous or previous['id']!=value['id']:
            select_value(self.next_status,value['status']);select_value(self.override,value['severity'] if value.get('severity_overridden') else 'policy');self.note.setText(value.get('note') or '')
    def save(self):
        if not self.current:return
        body={'status':self.next_status.currentData(),'reviewed_sample_count':self.current['sample_count']}
        if self.override.currentData()=='policy':body['use_policy_severity']=True
        else:body['severity']=self.override.currentData()
        if self.note.text().strip():body['note']=self.note.text().strip()
        key=self.current['id'];self.request('save',lambda:self.app.api.request('PATCH','/api/alerts/'+key,body),lambda _:self.saved())
    def saved(self):self.current=None;self.app.notify('Đã lưu trạng thái review.');self.refresh()


class Model(Page):
    def __init__(self,app):
        super().__init__(app,'model','Mô hình AI','Trang này giải thích cách AI hoạt động và kết quả trên bộ dữ liệu thử nghiệm. Để kiểm tra file của bạn, chọn Phân tích file.')
        self.metrics=Metrics(['Thuật toán','Thông tin đầu vào','Nhóm phân loại','Luồng xử lý'],
                             notes=['Mô hình đang dùng','Số trường AI có thể đọc','Số nhãn AI có thể chọn','Số luồng CPU dành cho AI'])
        self.box.addWidget(self.metrics)
        context=Card('AI đọc những gì?','AI xem các thông tin như độ dài, loại gói, tần số và tín hiệu. Mỗi loại gói có thể thiếu một số trường.')
        categories=text(' · '.join(CLASS_FULL.values()),'muted',True)
        categories.setToolTip('\n\n'.join(CLASS_FULL[key]+': '+value for key,value in CLASS_DESCRIPTIONS.items()));context.box.addWidget(categories)
        self.status=text('Đang đọc thông tin AI…','muted',True);context.box.addWidget(self.status);self.box.addWidget(context)
        benchmark=Card('AI làm đúng bao nhiêu trên dữ liệu thử nghiệm?','Precision cho biết trong các dòng AI chọn vào một nhóm, bao nhiêu phần trăm là đúng. Recall cho biết AI tìm được bao nhiêu phần trăm số dòng thực sự thuộc nhóm đó. F1 cân bằng hai chỉ số này.')
        self.benchmark_status=text('Máy chưa có báo cáo kiểm thử phù hợp để đối chiếu.','muted',True);benchmark.box.addWidget(self.benchmark_status)
        self.benchmark=DataTable([('label','Nhóm'),('precision','Precision'),('recall','Recall'),('f1','F1')],empty='Chưa có báo cáo dataset phù hợp với model hiện tại.',height=270);benchmark.box.addWidget(self.benchmark);self.box.addWidget(benchmark)
        self.tabs=QTabWidget();self.box.addWidget(self.tabs)
        features=QWidget();fb=QVBoxLayout(features);self.query=QLineEdit();self.query.setPlaceholderText('Tìm tên cột hoặc trường Wi-Fi…');fb.addWidget(self.query)
        self.table=DataTable([('feature','Cột model'),('awid_index','Vị trí AWID'),('awid_field','Thông tin AWID'),('tshark_field','Trường TShark')],height=330);fb.addWidget(self.table);self.features=[];self.query.textChanged.connect(self.filter);self.tabs.addTab(features,'Chi tiết đầu vào')
        visuals=QWidget();self.visuals_box=QVBoxLayout(visuals);self.visuals_box.addWidget(text('Ảnh kết quả huấn luyện đã lưu · không phải độ chính xác mạng hiện tại','muted',True));self.visual_labels=[]
        figures=QTabWidget();self.visuals_box.addWidget(figures)
        for name,title in (('confusion_matrix.png','Ma trận phân loại'),('feature_importance.png','Thông tin đầu vào quan trọng')):
            label=FittedImage(ROOT/'saved_models'/name);figures.addTab(label,title);self.visual_labels.append(label)
        self.tabs.addTab(visuals,'Biểu đồ đã lưu')
        self.detail=Details(260);self.tabs.addTab(self.detail,'Metadata & hash')
        self.finish()
    def refresh(self):
        if not self.loaded:self.request('refresh',lambda:(self.app.api.get('/api/model/info'),self.app.api.get('/api/model/insights')))
    def received(self,value):
        info,insight=value
        for widget,value in zip(self.metrics.values,[info['algorithm'],info['schema']['count'],len(info['classes']),info['runtime_cpu_threads']]):widget.setText(str(value));widget.setStyleSheet('font-size:23px')
        recorded=info.get('recorded_training_metadata') or {};accuracy=recorded.get('last_accuracy');f1=recorded.get('last_macro_f1')
        self.status.setText(f"Trong kết quả đã lưu, AI phân loại đúng {accuracy:.2%} số dòng. Điểm F1 trung bình của bốn nhóm là {f1:.2%}.\nChưa kiểm chứng hiệu quả trên mạng độc lập." if accuracy is not None and f1 is not None else 'AI xử lý trên máy. Chưa có đánh giá mạng độc lập.')
        self.features=insight['features'];self.filter();self.detail.set(info);self.load_benchmark(info);self.loaded=True
    def load_benchmark(self,info):
        candidates=sorted((ROOT/'work/awid-test-search').glob('*/evaluation.json'),reverse=True)[:5]
        for path in candidates:
            try:
                if path.stat().st_size>128*1024:continue
                value=json.loads(path.read_text(encoding='utf-8'))
                if value.get('status')!='evaluated' or value.get('scope')!='awid-test' or value.get('artifact_sha256_after')!=info['checksums']:continue
                metrics=value['metrics'];rows=metrics['per_class']
                if len(rows)!=4:continue
                self.benchmark.set(rows);self.benchmark_status.setText(f"Bản sao AWID Test · {number(metrics['evaluated_rows'])} dòng · Tỷ lệ đoán đúng {metrics['accuracy']:.2%} · Macro-F1 {metrics['macro_f1']:.2%}\nChưa xác minh độc lập nguồn dữ liệu và mức trùng với tập huấn luyện. Xem cột Recall để biết nhóm nào dễ bị bỏ sót.")
                self.benchmark_status.setToolTip(str(path));return
            except (OSError,ValueError,KeyError,TypeError):continue
    def filter(self):
        term=self.query.text().casefold();self.table.set([r for r in self.features if term in json.dumps(r,ensure_ascii=False).casefold()])


class Reports(Page):
    def __init__(self,app):
        super().__init__(app,'reports','Báo cáo','Xuất kết quả đã hoàn tất thành CSV hoặc PDF. Nguồn dữ liệu và phạm vi giữ lại luôn được ghi rõ.')
        self.offset=0;self.pending_job=None
        form=Card('Tạo báo cáo');self.job=combo([]);self.scope=combo([('Tóm tắt kết quả','summary'),('Chi tiết kỹ thuật','retained_detections'),('Cảnh báo chi tiết','threat_events')]);self.format=combo([('CSV','csv'),('PDF tóm tắt','pdf')])
        form.box.addLayout(row(self.job,self.scope,self.format));self.format.currentIndexChanged.connect(self.format_changed)
        form.box.addWidget(text('Tóm tắt: số mẫu, phân loại và nhận định bằng tiếng Việt. Chi tiết kỹ thuật: dữ liệu từng dòng để đối chiếu.','muted',True))
        self.capability=text('Đang kiểm tra khả năng xuất…','muted');form.box.addWidget(self.capability);self.create_button=button('Tạo báo cáo',self.create,'reports','primary');form.box.addWidget(self.create_button);self.box.addWidget(form)
        listing=Card('Báo cáo đã tạo');self.table=DataTable([('id','Mã báo cáo'),('format','Định dạng'),('scope','Nội dung'),('status','Trạng thái'),('created_at','Thời gian')],empty='Chưa có báo cáo. Chọn một phiên hoàn tất để tạo báo cáo.',height=320);listing.box.addWidget(self.table);self.pager(listing.box,self.page)
        listing.box.addLayout(row(button('Lưu file về máy',self.download,'download'),button('Xóa báo cáo',self.delete,'trash','danger')));self.box.addWidget(listing);self.limits=technical(self.box,'Giới hạn xuất báo cáo');self.finish()
    def select_job(self,key):self.pending_job=key;self.refresh()
    def format_changed(self):
        if self.format.currentData()=='pdf':select_value(self.scope,'threat_events')
        self.scope.setEnabled(self.format.currentData()!='pdf')
    def refresh(self):
        offset=self.offset
        self.request('refresh',lambda:(self.app.api.get('/api/reports',limit=self.app.page_size,offset=offset),self.app.api.get('/api/analysis/jobs',status='complete',limit=200),self.app.api.get('/api/reports/capabilities')),lambda value:self.received(value) if self.offset==offset else None)
    def received(self,value):
        reports,jobs,capabilities=value;self.table.set(reports['items']);self.page_info(reports);selected=self.pending_job or self.job.currentData();self.job.clear()
        for item in jobs['items']:self.job.addItem(f"{item['filename']} · {number((item.get('summary') or {}).get('samples',0))} mẫu",item['id'])
        select_value(self.job,selected);self.pending_job=None;self.create_button.setEnabled(bool(jobs['items']));self.capability.setText('CSV sẵn sàng · PDF '+('sẵn sàng' if capabilities.get('pdf') else 'chưa có thư viện/font phù hợp'));self.limits.set(capabilities)
        self.format.model().item(1).setEnabled(bool(capabilities.get('pdf')))
    def create(self):
        if not self.job.currentData():self.app.error(ValueError('Chọn phiên đã phân tích hoàn tất.'));return
        body={'job_id':self.job.currentData(),'scope':self.scope.currentData(),'format':self.format.currentData()}
        if body['scope']=='summary':body.update(scope='retained_detections',layout='summary')
        self.request('create',lambda:self.app.api.request('POST','/api/reports',body),lambda _:self.refresh())
    def page(self,step):self.offset=max(0,self.offset+step*self.app.page_size);self.refresh()
    def download(self):
        item=self.table.current()
        if not item:self.app.error(ValueError('Chọn báo cáo để lưu.'));return
        path=save_file(self,'wifi-report-'+item['id'][:8]+'.'+item['format'])
        if path:self.request('download',lambda:self.app.api.download(item['id'],path),lambda _:self.app.notify('Đã lưu báo cáo: '+path))
    def delete(self):
        item=self.table.current()
        if item and confirm(self,'Xóa báo cáo','Xóa bản báo cáo đang lưu trong ứng dụng?',True):self.request('delete',lambda:self.app.api.request('DELETE','/api/reports/'+item['id']),lambda _:self.refresh())


class Settings(Page):
    def __init__(self,app):
        super().__init__(app,'settings','Cài đặt','Bạn có thể đổi cỡ chữ và màu giao diện. Nếu mới sử dụng, hãy giữ các cài đặt xử lý mặc định.')
        appearance=Card('Giao diện','Bấm Áp dụng giao diện để thấy thay đổi ngay.')
        self.theme=combo([('Tối · Midnight SOC','dark'),('Sáng · Slate','light')]);select_value(self.theme,app.theme_name)
        self.font=QSpinBox();self.font.setRange(12,16);self.font.setValue(app.font_size)
        field(appearance.box,'Chế độ hiển thị',self.theme);field(appearance.box,'Cỡ chữ giao diện',self.font)
        appearance.box.addWidget(button('Áp dụng giao diện',self.appearance,'sun','primary'))
        inference=Card('Xử lý và hiển thị','Điểm dưới ngưỡng sẽ được đánh dấu để kiểm tra thêm. Nhãn AI giữ nguyên. Chờ phân tích xong trước khi lưu.')
        self.threshold=QDoubleSpinBox();self.threshold.setRange(0,1);self.threshold.setDecimals(2);self.threshold.setSingleStep(.05)
        self.batch=combo([(str(x),x) for x in (32,64,128,256,512)]);self.page_size=QSpinBox();self.page_size.setRange(1,200)
        field(inference.box,'Ngưỡng đánh dấu điểm thấp',self.threshold);field(inference.box,'Số mẫu xử lý cùng lúc',self.batch);field(inference.box,'Số dòng mỗi trang',self.page_size)
        inference.box.addWidget(button('Lưu cấu hình xử lý',self.save,'check','primary'));self.add_split(appearance,inference)
        resources=Card('Tài nguyên và lưu trữ','Khi hết dung lượng cho phép, ứng dụng có thể từ chối lưu bản ghi hoặc báo cáo mới.')
        self.resource_text=text('Đang đọc trạng thái…','muted',True);resources.box.addWidget(self.resource_text);self.info=technical(resources.box,'Giới hạn kỹ thuật',240);self.box.addWidget(resources);self.finish()
    def refresh(self):
        if not self.loaded:self.request('refresh',lambda:self.app.api.get('/api/settings'))
        self.update_health()
    def received(self,value):
        settings=value['settings'];self.threshold.setValue(settings['confidence_threshold']);select_value(self.batch,settings['batch_size']);self.page_size.setValue(settings['page_size']);self.app.page_size=settings['page_size'];self.app.limits=value['read_only_limits'];self.info.set(value['read_only_limits']);self.loaded=True;self.update_health()
    def appearance(self):self.app.font_size=self.font.value();self.app.apply_theme(self.theme.currentData(),save=True);self.app.notify('Đã lưu giao diện.');self.app.pages['model'].update()
    def update_health(self):
        health=getattr(self.app,'health',{}) or {};database=health.get('database') or {};storage=health.get('storage') or {}
        limits=self.app.limits
        if not limits:self.resource_text.setText('Đang đọc giới hạn lưu trữ…');return
        mib=lambda key:f"{limits[key]/1048576:g}"
        self.resource_text.setText(
            f"SQLite: {database.get('bytes',0)/1048576:.2f} / {mib('database_bytes_including_wal_shm')} MiB\n"
            f"Capture: {storage.get('capture_bytes',0)/1048576:.2f} / {mib('capture_bytes')} MiB · "
            f"báo cáo: {storage.get('report_bytes',0)/1048576:.2f} / {mib('report_bytes')} MiB\n"
            f"Upload CSV tối đa {mib('csv_upload_bytes')} MiB · capture {mib('capture_upload_bytes')} MiB\n"
            f"{limits['analysis_workers']} worker · {limits['inference_cpu_threads']} luồng inference · dữ liệu xử lý trên máy")
    def save(self):
        body={'confidence_threshold':self.threshold.value(),'batch_size':self.batch.currentData(),'page_size':self.page_size.value(),'theme':self.app.theme_name}
        self.request('save',lambda:self.app.api.request('PUT','/api/settings',body),self.saved)
    def saved(self,value):self.app.page_size=value['settings']['page_size'];self.app.notify('Đã lưu cấu hình xử lý.');self.loaded=False;self.refresh()
