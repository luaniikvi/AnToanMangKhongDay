"""Native Qt SOC shell. Reuses the existing bounded API/runtime and estimator."""

import json
import logging
from pathlib import Path
import sys
import threading
import time

from PySide6.QtCore import Qt,QTimer,QSize,Signal,QObject,QSettings
from PySide6.QtGui import QFont,QIcon,QKeySequence,QShortcut,QPalette,QColor
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QFrame,QVBoxLayout,QHBoxLayout,
    QStackedWidget,QLineEdit,QDialog,QListWidget,QLabel,QPushButton)

from .api import LocalClient,Worker,EventWatcher
from .runtime import LocalRuntime
from .design import DARK,LIGHT,stylesheet,icon,text,button
from .qt_base import confirm
from .qt_pages import Dashboard,Analysis,Monitoring,Alerts,History,Model,Reports,Settings
from .presentation import present_analysis

PAGES=[('dashboard','Tổng quan',Dashboard),('analysis','Phân tích file',Analysis),('live','Giám sát Wi-Fi',Monitoring),
       ('alerts','Cảnh báo',Alerts),('history','Lịch sử kết quả',History),('model','Mô hình AI',Model),
       ('reports','Báo cáo',Reports),('settings','Cài đặt',Settings)]


class Shutdown(QObject):
    finished=Signal(bool)


class SentinelWindow(QMainWindow):
    def __init__(self,host):
        # Load trusted inference libraries/artifact before Qt starts dispatching
        # paint events. PySide's numpy conversion can otherwise contend with
        # the background runtime's first heavy imports on Windows.
        from backend.app.core.inference import get_inference_engine
        get_inference_engine().load()
        super().__init__();self.host=host;self.worker=Worker();self.api=None;self.events=None;self.ready=False
        QSettings.setDefaultFormat(QSettings.Format.IniFormat)
        QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,str(Path(host.runtime_dir)/'gui-config'))
        self.page_size=50;self.limits={};self.health={};self.page='dashboard';self.last_refresh=0.;self.last_health=0.
        self.closing=False;self.closed=False;self.error_log=[];self.shutdown=Shutdown();self.shutdown.finished.connect(self.shutdown_done)
        self.appearance_path=Path(host.runtime_dir)/'desktop-appearance.json';appearance={}
        try:
            if self.appearance_path.is_file() and self.appearance_path.stat().st_size<4096:appearance=json.loads(self.appearance_path.read_text(encoding='utf-8'))
        except (OSError,ValueError):pass
        self.theme_name=appearance.get('theme','dark');self.theme_name=self.theme_name if self.theme_name in ('dark','light') else 'dark'
        self.font_size=max(12,min(16,int(appearance.get('font_size',13))));self.collapsed=bool(appearance.get('collapsed',False));self.colors=DARK if self.theme_name=='dark' else LIGHT
        self.setWindowTitle('WiFi Sentinel AI')
        self.setWindowIcon(QIcon(str(Path(__file__).with_name('assets') / 'sentinel.ico')))
        self.resize(1440,960);self.setMinimumSize(1000,680)
        shell=QWidget();shell.setObjectName('shell');self.setCentralWidget(shell);layout=QHBoxLayout(shell);layout.setContentsMargins(0,0,0,0);layout.setSpacing(0)
        self.sidebar=QFrame();self.sidebar.setObjectName('sidebar');self.side=QVBoxLayout(self.sidebar);self.side.setContentsMargins(14,24,14,18);self.side.setSpacing(7);layout.addWidget(self.sidebar)
        brand=QHBoxLayout();logo=QLabel();logo.setPixmap(icon('shield','#42cee5',30).pixmap(30,30));brand.addWidget(logo);self.brand=text('WiFi Sentinel','brand');brand.addWidget(self.brand);self.side.addLayout(brand)
        self.brand_caption=text('SECURITY OPERATIONS','eyebrow');self.side.addWidget(self.brand_caption);self.side.addSpacing(28)
        self.nav={}
        for key,title,kind in PAGES:
            if key=='model':self.side.addSpacing(22)
            nav=button(title,lambda name=key:self.navigate(name),key);nav.setProperty('nav',True);nav.setCheckable(True);nav.setIconSize(QSize(19,19));nav.setToolTip(title);self.nav[key]=nav;self.side.addWidget(nav)
        self.side.addStretch();self.local_label=text('LOCAL · DỮ LIỆU TRÊN MÁY','eyebrow');self.side.addWidget(self.local_label)
        self.model_side=text('Đang nạp mô hình…','muted');self.side.addWidget(self.model_side)
        self.collapse=button('Thu gọn',self.toggle_sidebar,'collapse','ghost');self.side.addWidget(self.collapse)
        right=QVBoxLayout();right.setContentsMargins(0,0,0,0);right.setSpacing(0);layout.addLayout(right,1)
        header=QFrame();header.setObjectName('topbar');header.setFixedHeight(72);bar=QHBoxLayout(header);bar.setContentsMargins(26,0,26,0)
        self.breadcrumb=text('KHÔNG GIAN GIÁM SÁT  /  TỔNG QUAN','eyebrow');bar.addWidget(self.breadcrumb);bar.addStretch()
        self.connection=text('Đang khởi động…','muted');bar.addWidget(self.connection)
        self.ai=text('AI đang nạp','muted');bar.addWidget(self.ai);bar.addSpacing(12)
        self.command=button('Tìm trang   Ctrl+K',self.open_command_palette,'search','ghost');bar.addWidget(self.command)
        self.theme_button=button('',self.toggle_theme,'sun');self.theme_button.setToolTip('Chuyển giao diện sáng / tối');bar.addWidget(self.theme_button)
        self.refresh_button=button('',self.refresh,'refresh');self.refresh_button.setToolTip('Làm mới trang hiện tại');bar.addWidget(self.refresh_button)
        right.addWidget(header)
        self.toast=QFrame();self.toast.setObjectName('toast');toast_box=QHBoxLayout(self.toast);toast_box.setContentsMargins(16,9,12,9)
        self.toast_label=text('',wrap=True);toast_box.addWidget(self.toast_label,1);toast_box.addWidget(button('',self.toast.hide,'close','ghost'));self.toast.hide();right.addWidget(self.toast)
        self.stack=QStackedWidget();right.addWidget(self.stack,1);self.pages={}
        for key,title,kind in PAGES:
            page=kind(self);self.pages[key]=page;self.stack.addWidget(page)
        self.apply_theme(self.theme_name);self.update_sidebar();self.navigate('dashboard')
        QShortcut(QKeySequence('Ctrl+K'),self,self.open_command_palette);QShortcut(QKeySequence('Ctrl+R'),self,self.refresh)
        QShortcut(QKeySequence('Ctrl+='),self,lambda:self.zoom(1));QShortcut(QKeySequence('Ctrl+-'),self,lambda:self.zoom(-1))
        self.timer=QTimer(self);self.timer.setInterval(100);self.timer.timeout.connect(self.tick);self.timer.start();self.host.start()
    def zoom(self,delta):self.font_size=max(12,min(16,self.font_size+delta));self.apply_theme(self.theme_name,True)
    def apply_theme(self,name,save=False):
        self.theme_name=name;self.colors=DARK if name=='dark' else LIGHT
        c=self.colors;palette=QPalette()
        for role,key in ((QPalette.ColorRole.Window,'bg'),(QPalette.ColorRole.WindowText,'text'),
                         (QPalette.ColorRole.Base,'inset'),(QPalette.ColorRole.AlternateBase,'panel'),
                         (QPalette.ColorRole.Text,'text'),(QPalette.ColorRole.Button,'panel'),
                         (QPalette.ColorRole.ButtonText,'text'),(QPalette.ColorRole.Highlight,'selected'),
                         (QPalette.ColorRole.HighlightedText,'text'),(QPalette.ColorRole.ToolTipBase,'panel'),
                         (QPalette.ColorRole.ToolTipText,'text'),(QPalette.ColorRole.Light,'line'),
                         (QPalette.ColorRole.Mid,'line'),(QPalette.ColorRole.Dark,'bg'),(QPalette.ColorRole.Link,'accent')):
            palette.setColor(role,QColor(c[key]))
        palette.setColor(QPalette.ColorGroup.Disabled,QPalette.ColorRole.Text,QColor(c['muted']))
        palette.setColor(QPalette.ColorGroup.Disabled,QPalette.ColorRole.ButtonText,QColor(c['muted']))
        QApplication.instance().setPalette(palette)
        self.setStyleSheet(stylesheet(c,self.font_size))
        for control in self.findChildren(QPushButton):
            glyph=control.property('glyph')
            if glyph:control.setIcon(icon(glyph,c['on'] if control.property('variant')=='primary' else c['bad'] if control.property('variant')=='danger' else c['muted']))
        for key,nav in self.nav.items():nav.setIcon(icon(key,self.colors['accent'] if key==self.page else self.colors['muted']))
        for page in self.pages.values():page.update()
        settings=self.pages['settings'];settings.theme.setCurrentIndex(settings.theme.findData(name));settings.font.setValue(self.font_size)
        if self.health:self.health_received(self.health)
        analysis=self.pages['analysis']
        if analysis.job:analysis.heading.setStyleSheet('color:'+c[present_analysis(analysis.job).tone])
        self.toast_label.setStyleSheet('color:'+c['bad' if self.toast.property('error') else 'text'])
        self.theme_button.setIcon(icon('sun',self.colors['muted']));self.refresh_button.setIcon(icon('refresh',self.colors['muted']))
        if save:self.save_appearance()
    def save_appearance(self):
        try:
            self.appearance_path.parent.mkdir(parents=True,exist_ok=True)
            part=self.appearance_path.with_suffix('.tmp');part.write_text(json.dumps({'theme':self.theme_name,'font_size':self.font_size,'collapsed':self.collapsed}),encoding='utf-8');part.replace(self.appearance_path)
        except OSError as exc:self.error(exc)
    def toggle_theme(self):
        self.apply_theme('light' if self.theme_name=='dark' else 'dark',True)
    def toggle_sidebar(self):self.collapsed=not self.collapsed;self.update_sidebar();self.save_appearance()
    def resizeEvent(self,event):
        if hasattr(self,'breadcrumb'):
            compact=self.width()<1200;self.breadcrumb.setVisible(not compact)
            self.command.setText('Tìm trang' if compact else 'Tìm trang   Ctrl+K');self.command.setToolTip('Tìm trang · Ctrl+K')
        super().resizeEvent(event)
    def update_sidebar(self):
        self.sidebar.setFixedWidth(74 if self.collapsed else 236)
        for key,title,kind in PAGES:self.nav[key].setText('' if self.collapsed else title)
        for widget in (self.brand,self.brand_caption,self.local_label,self.model_side):widget.setVisible(not self.collapsed)
        self.collapse.setText('' if self.collapsed else 'Thu gọn')
    def navigate(self,key):
        self.page=key;self.stack.setCurrentWidget(self.pages[key]);self.breadcrumb.setText('KHÔNG GIAN GIÁM SÁT  /  '+dict((k,t) for k,t,_ in PAGES)[key].upper())
        for name,nav in self.nav.items():nav.setChecked(name==key);nav.setIcon(icon(name,self.colors['accent'] if name==key else self.colors['muted']))
        if self.ready:self.pages[key].refresh()
    def open_command_palette(self):
        dialog=QDialog(self);dialog.setWindowTitle('Đi đến trang');dialog.resize(430,400);box=QVBoxLayout(dialog)
        search=QLineEdit();search.setPlaceholderText('Tìm trang…');listing=QListWidget();box.addWidget(search);box.addWidget(listing)
        def populate():
            listing.clear()
            for key,title,kind in PAGES:
                if search.text().casefold() in title.casefold():listing.addItem(title);listing.item(listing.count()-1).setData(Qt.ItemDataRole.UserRole,key)
            if listing.count():listing.setCurrentRow(0)
        def go():
            item=listing.currentItem()
            if item:self.navigate(item.data(Qt.ItemDataRole.UserRole));dialog.accept()
        search.textChanged.connect(populate);search.returnPressed.connect(go);listing.itemActivated.connect(lambda _:go());populate();dialog.exec()
    def notify(self,message,error=False):
        self.toast.setProperty('error',error);self.toast_label.setText(str(message)[:1400]);self.toast_label.setStyleSheet('color:'+self.colors['bad' if error else 'text']);self.toast.show();QTimer.singleShot(12000 if error else 6000,self.toast.hide)
    def error(self,exc):
        message=str(exc)[:1500];self.error_log.append(message);self.error_log=self.error_log[-30:];logging.getLogger(__name__).warning('Desktop request: %s',message);self.notify(message,True)
    def work(self,key,function,callback,on_error=None):
        if not self.ready:return False
        return self.worker.submit(key,function,callback,on_error or self.error)
    def refresh(self):
        if self.ready:self.pages[self.page].refresh();self.last_refresh=time.monotonic()
    def tick(self):
        self.worker.drain()
        if self.closing:return
        if not self.ready and self.host.ready:
            self.api=LocalClient(self.host.port);self.events=EventWatcher(self.host.port);self.ready=True;self.pages['settings'].refresh();self.refresh()
        elif not self.ready and self.host.error:self.connection.setText('Dịch vụ chưa sẵn sàng');self.notify(self.host.error,True)
        if self.ready:
            now=time.monotonic()
            if now-self.last_health>=5:self.work('health',lambda:self.api.get('/api/health'),self.health_received);self.last_health=now
            if now-self.last_refresh>=3 or (self.events.changed.is_set() and now-self.last_refresh>=1):self.events.changed.clear();self.refresh()
    def health_received(self,value):
        self.health=value;self.connection.setText('Ứng dụng sẵn sàng' if value['status']=='ok' else 'Ứng dụng cần kiểm tra');self.connection.setStyleSheet('color:'+self.colors['good' if value['status']=='ok' else 'warn'])
        self.ai.setText('AI sẵn sàng' if value.get('model_loaded') else 'AI chưa sẵn sàng');self.model_side.setText('LightGBM · Xử lý trên máy')
        if self.page=='settings':self.pages['settings'].update_health()
    def closeEvent(self,event):
        if self.closed:event.accept();return
        event.ignore()
        if self.closing:return
        jobs=self.health.get('jobs') or {}
        if (jobs.get('stream_active') or jobs.get('admitted_uploads_and_jobs')) and not confirm(self,'Dừng tác vụ và đóng','Có tác vụ đang hoạt động. Dừng tác vụ và đóng ứng dụng?'):return
        self.closing=True;self.notify('Đang dừng tác vụ và đóng dịch vụ local…');self.stack.setEnabled(False)
        def close_services():
            try:
                events_ok=self.events.close() if self.events else True
                host_ok=self.host.close();worker_ok=self.worker.close(5);ok=events_ok and host_ok and worker_ok
            except Exception:ok=False
            self.shutdown.finished.emit(ok)
        threading.Thread(target=close_services,name='qt-desktop-close',daemon=True).start()
    def shutdown_done(self,ok):
        if ok:self.closed=True;self.timer.stop();self.close()
        else:self.closing=False;self.stack.setEnabled(True);self.error(RuntimeError('Chưa xác nhận dọn sạch tác vụ. Hãy kiểm tra và thử đóng lại.'))


def run(runtime_dir,*,port=0,tshark=None):
    app=QApplication.instance() or QApplication(sys.argv[:1]);app.setStyle('Fusion');app.setApplicationName('WiFi Sentinel AI');app.setFont(QFont('Segoe UI',10))
    host=LocalRuntime(runtime_dir,port=port,tshark=tshark);window=SentinelWindow(host);window.show()
    try:app.exec()
    finally:host.close()
