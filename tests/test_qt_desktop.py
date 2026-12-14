"""Qt contracts against isolated real services, never physical capture/efficacy."""

import time
import threading
from pathlib import Path
import pytest
from PySide6.QtCore import Qt,QMimeData,QUrl,QPointF,QTimer
from PySide6.QtGui import QDragEnterEvent,QDropEvent,QPalette
from PySide6.QtWidgets import QApplication,QFileDialog,QAbstractItemView,QLineEdit
from PySide6.QtTest import QTest
from desktop.qt_app import SentinelWindow
from desktop.runtime import LocalRuntime
from desktop.design import Rows,SortRows,DataTable,Details
from backend.app.core.inference import artifact_checksums


def until(app,predicate,timeout=60):
    deadline=time.monotonic()+timeout
    while not predicate() and time.monotonic()<deadline:app.processEvents();time.sleep(.025)
    assert predicate()


@pytest.fixture(scope='module')
def qt_application():
    app=QApplication.instance() or QApplication([]);app.setStyle('Fusion');app.setQuitOnLastWindowClosed(False)
    yield app


@pytest.fixture(scope='module')
def window(qt_application,tmp_path_factory):
    before=artifact_checksums();path=tmp_path_factory.mktemp('qt-native');host=LocalRuntime(path)
    widget=SentinelWindow(host);widget.show();until(qt_application,lambda:widget.ready and widget.pages['settings'].loaded)
    yield widget
    widget.health=widget.api.get('/api/health');widget.close();until(qt_application,lambda:widget.closed,35)
    assert not host.thread.is_alive() and not widget.worker.thread.is_alive()
    assert not widget.events.thread.is_alive()
    assert artifact_checksums()==before


def test_eight_workspaces_dark_default_and_sidebar(window,qt_application):
    assert len(window.pages)==8 and window.theme_name=='dark'
    assert {16, 32, 48, 256} <= {size.width() for size in window.windowIcon().availableSizes()}
    for name in window.pages:
        window.navigate(name);until(qt_application,lambda:not window.worker.pending)
    assert not window.api.get('/api/capture/status')['active']
    window.toggle_sidebar();assert window.sidebar.width()==74
    window.toggle_sidebar();assert window.sidebar.width()==236
    window.toggle_theme();assert window.theme_name=='light'
    assert window.pages['settings'].theme.currentData()=='light'
    window.toggle_theme();assert window.theme_name=='dark'
    window.resize(1000,720);model=window.pages['model'];window.navigate('model');model.tabs.setCurrentIndex(1)
    assert [model.tabs.tabText(i) for i in range(model.tabs.count())]==[
        'Chi tiết đầu vào','Biểu đồ đã lưu','Metadata & hash']
    assert len(model.features)==75
    qt_application.processEvents();QTest.qWait(100)
    assert model.horizontalScrollBar().maximum()==0
    for image in model.visual_labels:
        if image.isVisible():assert image.pixmap().width()<=image.width()
    model.tabs.setCurrentIndex(0);window.resize(1440,960)


def test_drag_drop_upload_pagination_quality_and_report(window,qt_application,tmp_path):
    path=tmp_path/'CONTRACT-Qt.csv';values=['?']*154;values[7]='64'
    path.write_text((','.join(values)+'\n')*63,encoding='utf-8')
    page=window.pages['analysis'];window.navigate('analysis')
    mime=QMimeData();mime.setUrls([QUrl.fromLocalFile(str(path))])
    enter=QDragEnterEvent(QPointF(page.drop.rect().center()),Qt.DropAction.CopyAction,mime,Qt.MouseButton.LeftButton,Qt.KeyboardModifier.NoModifier)
    QApplication.sendEvent(page.drop,enter);assert enter.isAccepted()
    drop=QDropEvent(QPointF(page.drop.rect().center()),Qt.DropAction.CopyAction,mime,Qt.MouseButton.LeftButton,Qt.KeyboardModifier.NoModifier)
    QApplication.sendEvent(page.drop,drop);assert page.path==path
    QTest.mouseClick(page.start_button,Qt.MouseButton.LeftButton)
    until(qt_application,lambda:page.job is not None and page.job['status']=='complete')
    assert page.job['summary']['samples']==63
    assert page.job['summary']['input_information']['single_value_samples']==63
    assert page.heading.text()=='Thông tin đầu vào còn hạn chế'
    assert page.label_check.isHidden() and not page.label_check.text()
    assert not page.tabs.isTabVisible(1) and page.records.table.isColumnHidden(1)
    assert page.truth.isHidden() and page.comparison.isHidden()
    assert len(page.records.model.rows)==50 and page.next.isEnabled()
    page.page(1);until(qt_application,lambda:len(page.records.model.rows)==13)
    page.records.search.setText('Bình thường');assert page.records.proxy.rowCount()==13
    page.report();reports=window.pages['reports'];until(qt_application,lambda:reports.job.currentData()==page.job_id)
    reports.create();until(qt_application,lambda:bool(reports.table.model.rows))
    item=reports.table.model.rows[0];target=tmp_path/'CONTRACT-report.csv'
    window.api.download(item['id'],target)
    assert item['metadata']['layout']=='summary' and 'Tổng số mẫu,63' in target.read_text(encoding='utf-8-sig')
    reports.format.setCurrentIndex(1);assert reports.scope.currentData()=='threat_events' and not reports.scope.isEnabled()
    reports.format.setCurrentIndex(0)


def test_history_filter_settings_validation_and_idle_start(window,qt_application):
    history=window.pages['history'];window.navigate('history');until(qt_application,lambda:not window.worker.pending)
    history.query.setText('CONTRACT-no-match');history.apply();until(qt_application,lambda:not window.worker.pending)
    assert not history.table.model.rows
    history.query.clear();history.apply();until(qt_application,lambda:not window.worker.pending)
    assert history.table.model.rows
    assert history.table.model.rows[0]['filename']=='CONTRACT-Qt.csv'
    settings=window.pages['settings'];settings.page_size.setValue(25);settings.save()
    until(qt_application,lambda:window.page_size==25)
    monitoring=window.pages['live'];monitoring.start_live()
    assert 'Chọn thiết bị' in window.error_log[-1]
    assert not window.api.get('/api/capture/status')['active']


@pytest.mark.parametrize('theme',['dark','light'])
def test_file_picker_has_readable_palette_and_selects_local_file(window,qt_application,tmp_path,theme):
    window.apply_theme(theme);page=window.pages['analysis'];window.navigate('analysis')
    path=tmp_path/'CONTRACT-picker.csv';path.write_text('1,2,3\n',encoding='utf-8')
    observed={}
    def accept_dialog():
        dialog=QApplication.activeModalWidget()
        if not isinstance(dialog,QFileDialog):observed['error']='File dialog did not open';return
        observed['non_native']=dialog.testOption(QFileDialog.Option.DontUseNativeDialog)
        observed['base']=dialog.palette().color(QPalette.ColorRole.Base).name()
        observed['text']=dialog.palette().color(QPalette.ColorRole.Text).name()
        dialog.setDirectory(str(tmp_path));dialog.findChild(QLineEdit,'fileNameEdit').setText(str(path))
        QTimer.singleShot(300,dialog.accept);QTimer.singleShot(5000,dialog.reject)
    QTimer.singleShot(150,accept_dialog);page.choose()
    assert observed.get('non_native') and observed['base'] in (window.colors['bg'],window.colors['inset'])
    assert observed['text']==window.colors['text'] and observed['base']!=observed['text']
    assert page.path==path,(str(page.path),str(path),window.error_log)


def test_review_form_loads_current_values_and_keeps_unsaved_edits(window,qt_application):
    # UI presentation fixture only: never inserted into application storage.
    value=dict(id='CONTRACT-ui-only',title='CONTRACT review',sample_count=1,mode='offline',
               status='resolved',severity='high',severity_overridden=True,note='UI contract fixture, not attack evidence.')
    alerts=window.pages['alerts'];alerts.selected(value)
    assert alerts.next_status.currentData()=='resolved' and alerts.override.currentData()=='high'
    assert alerts.note.text()==value['note']
    alerts.note.setText('Unsaved contract edit');alerts.selected(dict(alerts.current))
    assert alerts.note.text()=='Unsaved contract edit'
    alerts.current=None


def test_numeric_table_sort(qt_application):
    source=Rows([('score','Điểm')]);source.set([{'score':10},{'score':2}]);proxy=SortRows();proxy.setSourceModel(source)
    proxy.sort(0,Qt.SortOrder.AscendingOrder)
    assert proxy.index(0,0).data(Qt.ItemDataRole.UserRole)==2


def test_background_reads_keep_all_page_layouts_and_scroll_positions(window,qt_application):
    window.toast.hide()
    for name,page in window.pages.items():
        window.navigate(name);until(qt_application,lambda:not window.worker.pending);QTest.qWait(60)
        page.verticalScrollBar().setValue(min(100,page.verticalScrollBar().maximum()//2));QTest.qWait(40)
        def geometry():
            anchor=page.box.itemAt(3).widget()
            return (anchor.y(),anchor.height(),page.verticalScrollBar().value(),page.verticalScrollBar().maximum())
        initial=geometry();first=threading.Event();second=threading.Event()
        def read(gate):
            assert gate.wait(5),'Contract request gate timed out'
            return window.api.get('/api/health')
        try:
            assert page.request('stability-first',lambda:read(first),lambda value:None)
            assert page.request('stability-second',lambda:read(second),lambda value:None)
            until(qt_application,lambda:page.loading.isVisible(),3)
            assert geometry()==initial,(name,'loading',initial,geometry())
            first.set();until(qt_application,lambda:name+':stability-first' not in window.worker.pending)
            assert page.busy and page.loading.isVisible()
            assert geometry()==initial,(name,'overlapping request',initial,geometry())
        finally:first.set();second.set()
        until(qt_application,lambda:not window.worker.pending);QTest.qWait(60)
        assert not page.busy and not page.loading.isVisible()
        assert geometry()==initial,(name,'finished',initial,geometry())


def test_table_refresh_preserves_selection_scroll_sort_and_filter(qt_application):
    # Constructed UI records only, never submitted as telemetry or stored alerts.
    widget=DataTable([('value','CONTRACT value')]);widget.resize(600,330);widget.show()
    rows=[{'id':i,'value':i} for i in range(200)];widget.set(rows);QTest.qWait(60)
    widget.proxy.sort(0,Qt.SortOrder.DescendingOrder);widget.table.selectRow(120)
    widget.table.verticalScrollBar().setValue(widget.table.verticalScrollBar().maximum());QTest.qWait(30)
    selected=widget.current()['id'];scroll=widget.table.verticalScrollBar().value();resets=[];events=[]
    widget.model.modelReset.connect(lambda:resets.append(True));widget.selected.connect(events.append)
    try:
        for _ in range(3):widget.set([dict(row) for row in rows]);QTest.qWait(20)
        assert not resets and not events
        assert widget.current()['id']==selected and widget.table.verticalScrollBar().value()==scroll
        changed=[dict(row,note='Updated UI contract') for row in rows];widget.set(changed);QTest.qWait(30)
        assert not resets and widget.current()['id']==selected
        assert widget.table.verticalScrollBar().value()==scroll and widget.proxy.sortOrder()==Qt.SortOrder.DescendingOrder
        widget.search.setText(str(selected));QTest.qWait(20);filtered=widget.proxy.rowCount()
        widget.set([dict(row) for row in changed]);QTest.qWait(20)
        assert widget.search.text()==str(selected) and widget.proxy.rowCount()==filtered
    finally:widget.close()


def test_technical_details_refresh_keeps_reading_position(qt_application):
    widget=Details();widget.resize(600,180);widget.show()
    content='\n'.join('CONTRACT line '+str(i) for i in range(200));widget.set(content);QTest.qWait(30)
    try:
        widget.verticalScrollBar().setValue(700);position=widget.verticalScrollBar().value()
        widget.set(content);assert widget.verticalScrollBar().value()==position
        widget.set(content+'\nAdditional contract line');assert widget.verticalScrollBar().value()==position
    finally:widget.close()


def test_native_demo_xai_and_wireless(window,qt_application):
    from desktop.inspection import SampleDialog
    from desktop.wireless import WirelessDialog
    path=Path(__file__).resolve().parents[1]/'work/demo-offline/02-Doi-chieu/06-nhan-goc.csv'
    if not path.is_file():pytest.skip('No local AWID demo')
    page=window.pages['analysis']
    window.navigate('analysis')
    page.records.search.clear()
    page.set_file(path)
    page.analyze()
    until(qt_application,lambda:page.job and page.job['status']=='complete',90)
    assert 'Weighted-F1' in page.evaluation.toPlainText()
    page.comparison.setCurrentIndex(page.comparison.findData('flood_miss'))
    page.filter_rows()
    until(qt_application,lambda:page.records.model.rows and all(
        r['class_id']==0 and r['expected_class_id']==1 for r in page.records.model.rows))
    r=page.records.model.rows[0]
    data=window.api.get(f"/api/detections/{r['id']}/explanation")
    sample=SampleDialog(page,data)
    sample.show()
    try:
        for i,n in enumerate((5,10,20)):
            sample.category.setCurrentIndex(i)
            sample.top.setCurrentIndex(i)
            QTest.qWait(25)
            assert len(sample.chart.model.rows)==n
        assert sample.tabs.tabText(sample.tabs.currentIndex())=='Đọc nhanh'
        assert 'bỏ sót' in sample.verdict.text()
        frame=next(sample.tabs.widget(i) for i in range(sample.tabs.count()) if sample.tabs.tabText(i)=='Khung 802.11')
        assert 'wlan.fc.type' in frame.toPlainText()
    finally:sample.close()
    dialog=WirelessDialog(page,page.job)
    dialog.show()
    try:
        until(qt_application,lambda:dialog.tables['frames'].model.rows)
        assert [dialog.tabs.tabText(i) for i in range(dialog.tabs.count())]==['Khung và thiết bị','Biểu đồ']
        assert [dialog.section.itemData(i) for i in range(dialog.section.count())]==['frames','aps','devices']
        assert set(dialog.tables)=={'frames','aps','devices'} and not hasattr(dialog,'inventory')
        assert 'cảnh báo' not in dialog.state.text().lower()
        assert dialog.charts['types'] and dialog.charts['labels']
        dialog.section.setCurrentIndex(2)
        until(qt_application,lambda:dialog.tables['devices'].model.rows)
    finally:dialog.close()


def test_first_use_local_example_and_missed_rows(window,qt_application):
    from desktop.qt_pages import EXAMPLE
    if not EXAMPLE.is_file():pytest.skip('No local AWID demo')
    window.navigate('dashboard')
    page=window.pages['analysis']
    window.pages['dashboard'].example.click()
    assert window.page=='analysis' and page.path==EXAMPLE
    assert page.job_id is None and not page.uploading and not page.records.model.rows
    assert page.layout.isHidden() and page.review_button.isHidden()
    page.start_button.click()
    until(qt_application,lambda:page.job and page.job['status']=='complete',90)
    assert 'Mẫu AWID' in page.job['filename'] and page.job['mode']=='offline'
    assert page.tabs.isTabVisible(1) and not page.records.table.isColumnHidden(1)
    assert 'bất thường' in page.heading.text() and 'bỏ sót' in page.review_button.text()
    assert all(group in page.message.text() for group in ('Flooding','Impersonation','Injection'))
    assert page.label_check.isVisible() and 'bỏ sót' in page.label_check.text()
    results=page.job['summary']['metrics']
    assert 'Đánh giá kết quả dự đoán' in page.label_check.text()
    assert f"Dự đoán đúng: {results['correct']}" in page.label_check.text()
    assert f"Dự đoán sai: {results['incorrect']}" in page.label_check.text()
    assert 'Độ chính xác trên file này' in page.label_check.text()
    page.review_button.click()
    until(qt_application,lambda:page.records.model.rows and all(
        r['class_id']==0 and r['expected_class_id'] in (1,2,3) for r in page.records.model.rows))
    assert page.criteria['comparison']=='fn' and page.tabs.currentIndex()==0
    assert all(row['verdict']=='Bỏ sót' for row in page.records.model.rows)
    window.navigate('alerts')
    alerts=window.pages['alerts']
    until(qt_application,lambda:any(row.get('job_id')==page.job_id for row in alerts.table.model.rows))
    item=next(row for row in alerts.table.model.rows if row['job_id']==page.job_id)
    alerts.select(item)
    until(qt_application,lambda:page.job['filename'] in alerts.description.text())
    assert not window.api.get('/api/capture/status')['active']
