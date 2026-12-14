"""Desktop software contracts. Fixtures are NOT traffic or efficacy evidence."""

import os
import threading
import time

import pytest

from desktop.api import ApiError, EventWatcher, LocalClient, Worker
from desktop.runtime import LocalRuntime


@pytest.fixture(scope='module')
def native_host(tmp_path_factory):
    path = tmp_path_factory.mktemp('desktop-CONTRACT')
    host = LocalRuntime(path)
    host.start()
    deadline = time.monotonic() + 60
    while not host.ready and not host.error and time.monotonic() < deadline:
        time.sleep(.05)
    assert host.ready, host.error
    yield host
    port = host.port
    assert host.close() and not host.thread.is_alive()
    import socket
    with socket.socket() as probe:
        assert probe.connect_ex(('127.0.0.1', port)) != 0
    assert not host.app.state.runtime.db._thread.is_alive()
    assert not host.app.state.runtime.jobs._thread.is_alive()


def test_native_runtime_loads_real_model_without_starting_capture(native_host):
    api = LocalClient(native_host.port)
    health = api.get('/api/health')
    assert health['model_loaded'] and not health['jobs']['stream_active']
    assert native_host.sock.getsockname()[0] == '127.0.0.1'
    assert api.get('/api/model/info')['schema']['count'] == 75
    assert len(api.get('/api/model/insights')['features']) == 75
    assert api.get('/api/capture/status')['active'] is False
    assert api.get('/api/history')['total'] == 0


@pytest.mark.parametrize('path', ['https://example.com/api/test', '/ws/events', '/api/\r\nX-Test:bad', '/api/evil\\path'])
def test_native_transport_rejects_nonlocal_or_injected_paths(path):
    with pytest.raises(ValueError):
        LocalClient(8000).get(path)


def test_native_raw_upload_history_report_and_export(native_host, tmp_path):
    # Constructed numeric AWID rows exercise the pipeline, not model efficacy.
    api = LocalClient(native_host.port)
    source = tmp_path / 'CONTRACT-desktop.csv'
    source.write_text((',' .join(str(n % 2) for n in range(154)) + '\n') * 8, encoding='utf8')
    job = api.request('POST', '/api/analyze/csv', params={'filename': source.name, 'csv_layout': 'awid'}, upload=source, max_upload=32 * 1024 * 1024)
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        record = api.get('/api/analysis/jobs/' + job['id'])
        if record['status'] not in ('queued', 'running'):
            break
        time.sleep(.05)
    assert record['status'] == 'complete', record
    assert record['summary']['samples'] == 8
    records = api.get('/api/history', job_id=job['id'], limit=3, offset=3)
    assert records['total'] == 8 and len(records['items']) == 3
    report = api.request('POST', '/api/reports', {'job_id': job['id'], 'scope': 'retained_detections', 'format': 'csv'})
    target = tmp_path / 'CONTRACT-desktop-report.csv'
    result = api.download(report['id'], target)
    assert result['bytes'] > 0 and 'predicted_label' in target.read_text(encoding='utf-8-sig')
    assert not list(tmp_path.glob('.sentinel-download-*.part'))
    with pytest.raises(ValueError):
        api.download(report['id'], tmp_path / 'model.pkl')


def test_native_validation_and_upload_limit(native_host, tmp_path):
    api = LocalClient(native_host.port)
    data = tmp_path / 'CONTRACT-large.csv'
    data.write_bytes(b'1,2,3\n')
    with pytest.raises(ValueError):
        api.request('POST', '/api/analyze/csv', upload=data, params={'filename': data.name}, max_upload=1)
    with pytest.raises(ApiError) as error:
        api.request('POST', '/api/capture/start', {'authorized': False})
    assert error.value.code == 'validation_error'
    assert not api.get('/api/capture/status')['active']


def test_native_websocket_events_connect_and_close(native_host):
    events = EventWatcher(native_host.port)
    try:
        deadline = time.monotonic() + 10
        while not events.connected and time.monotonic() < deadline:
            time.sleep(.05)
        assert events.connected and events.changed.wait(2)
        assert not LocalClient(native_host.port).get('/api/capture/status')['active']
    finally:
        assert events.close() and not events.thread.is_alive()


def test_native_worker_backpressure_and_callbacks_on_owner_thread():
    worker = Worker()
    release = threading.Event()
    callbacks, errors = [], []
    owner = threading.get_ident()
    try:
        assert worker.submit('hold', lambda: release.wait(3), lambda v: callbacks.append(threading.get_ident()), errors.append)
        assert not worker.submit('hold', lambda: None, callbacks.append, errors.append)
        accepted = sum(worker.submit(str(i), lambda: None, callbacks.append, errors.append) for i in range(100))
        assert accepted <= 16
        assert worker.tasks.qsize() <= 16 and worker.results.maxsize == 24
        release.set()
        deadline = time.monotonic() + 3
        while worker.pending and time.monotonic() < deadline:
            worker.drain()
            time.sleep(.01)
        assert owner in callbacks and not errors
        assert worker.submit('error', lambda: 1 / 0, callbacks.append, errors.append)
        deadline = time.monotonic() + 3
        while 'error' in worker.pending and time.monotonic() < deadline:
            worker.drain()
            time.sleep(.01)
        assert isinstance(errors[0], ZeroDivisionError)
    finally:
        release.set()
        assert worker.close()


@pytest.mark.skipif(os.name != 'nt' and not os.environ.get('DISPLAY'), reason='Native Tk requires a desktop display')
def test_native_widget_workflows_on_isolated_real_services(tmp_path, monkeypatch):
    """Owned widget integration, not mouse automation or an efficacy benchmark."""
    import tkinter as tk
    from desktop.app import Desktop, LIGHT
    from desktop.runtime import configure_display
    from capture_fixtures import pcap_bytes
    configure_display()
    root = tk.Tk()
    root.withdraw()
    host = LocalRuntime(tmp_path / 'native-widget-CONTRACT')
    app = Desktop(root, host)
    callback_errors = []
    root.report_callback_exception = lambda kind, error, trace: callback_errors.append(error)
    def until(condition, timeout=35):
        deadline = time.monotonic() + timeout
        while not condition() and time.monotonic() < deadline:
            root.update()
            time.sleep(.03)
        assert condition(), (callback_errors, app.banner.cget('text'))
    try:
        until(lambda: app.ready and app.pages['settings'].loaded, 60)
        for name in app.pages:
            app.navigate(name)
            until(lambda: not app.worker.pending, 30)
        assert not callback_errors
        assert len(app.pages['model'].features) == 75
        source = tmp_path / 'CONTRACT-widget.csv'
        source.write_text((',' .join(str(n % 2) for n in range(154)) + '\n') * 64, encoding='utf8')
        monkeypatch.setattr('desktop.app.filedialog.askopenfilename', lambda **kwargs: str(source))
        page = app.pages['analysis']
        app.navigate('analysis')
        page.choose_file()
        assert page.path.get() == str(source)
        page.analyze()
        until(lambda: page.job_id is not None)
        until(lambda: '"status": "complete"' in (page.info.content or ''))
        assert page.total == 64 and len(page.records.rows) == 50
        assert page.result.view.phase == 'Hoàn tất'
        assert str(page.report_button.cget('state')) == 'normal'
        assert str(page.cancel_button.cget('state')) == 'disabled'
        assert float(page.progress.cget('value')) == 100
        assert not page._progress_running
        from tkinter import font as tkfont
        previous_font_size = tkfont.Font(root=root, font=page.info.cget('font')).actual('size')
        app.adjust_font(3)
        root.update()
        assert tkfont.Font(root=root, font=page.info.cget('font')).actual('size') > previous_font_size
        assert app.font_size == 16
        app.adjust_font(-3)
        report = app.pages['reports']
        app.navigate('reports')
        report.job.set(page.job_id)
        report.scope.set('retained_detections')
        report.create()
        until(lambda: bool(report.table.rows))
        report.table.tree.selection_set(next(iter(report.table.rows)))
        destination = tmp_path / 'CONTRACT-widget-export.csv'
        monkeypatch.setattr('desktop.app.filedialog.asksaveasfilename', lambda **kwargs: str(destination))
        report.download()
        until(lambda: destination.exists())
        assert 'predicted_label' in destination.read_text(encoding='utf-8-sig')
        if app.api.get('/api/reports/capabilities')['pdf']:
            report.format.set('pdf')
            report.scope.set('threat_events')
            report.create()
            until(lambda: any(row.get('format') == 'pdf' for row in report.table.rows.values()))
            report.table.tree.selection_set(next(key for key, row in report.table.rows.items() if row.get('format') == 'pdf'))
            pdf = tmp_path / 'CONTRACT-widget-export.pdf'
            monkeypatch.setattr('desktop.app.filedialog.asksaveasfilename', lambda **kwargs: str(pdf))
            report.download()
            until(lambda: pdf.exists())
            assert pdf.read_bytes().startswith(b'%PDF')
        app.navigate('live')
        live = app.pages['live']
        # Start with no consent/selection never reaches physical capture.
        live.start()
        assert not app.api.get('/api/capture/status')['active']
        recording = tmp_path / 'CONTRACT-widget.pcap'
        recording.write_bytes(pcap_bytes())
        monkeypatch.setattr('desktop.app.filedialog.askopenfilename', lambda **kwargs: str(recording))
        live.add_source()
        until(lambda: bool(live.sources))
        live.source.set(next(iter(live.sources)))
        live.speed.set('16.0')
        live.start_replay()
        until(lambda: bool(live.states.get('replay', {}).get('session_id')) and not live.states['replay']['active'])
        assert live.states['replay']['status'] == 'complete', live.states['replay']
        settings = app.pages['settings']
        app.navigate('settings')
        settings.theme.set('light')
        settings.page_size.set('25')
        settings.save()
        until(lambda: app.colors == LIGHT and app.page_size == 25)
        app.navigate('history')
        history = app.pages['history']
        history.mode.set('offline')
        history.apply()
        until(lambda: history.total == 64 and len(history.table.rows) == 25)
        history.page(1)
        until(lambda: history.paging.cget('text').startswith('25–50'))
        assert len(history.table.rows) == 25
        history.query.set('CONTRACT-no-matching-file')
        history.apply()
        until(lambda: history.total == 0 and not history.table.rows)
        app.navigate('analysis')
        page.path.set(str(tmp_path / 'CONTRACT-missing.pcap'))
        page.analyze()
        until(lambda: page.result.view.phase == 'Chưa bắt đầu')
        assert not page._progress_running
        assert str(page.analyze_button.cget('state')) == 'normal'
        assert str(page.report_button.cget('state')) == 'disabled'
        assert not callback_errors
        assert not app.api.get('/api/capture/status')['active']
    finally:
        # Refresh the isolated runtime after replay, before its periodic health poll.
        if app.ready:
            app.health = app.api.get('/api/health')
        app.close()
        deadline = time.monotonic() + 30
        while not app.closed.is_set() and time.monotonic() < deadline:
            root.update()
            time.sleep(.05)
        assert app.closed.is_set()
        assert not host.thread.is_alive() and not app.worker.thread.is_alive()
        if app.events:
            assert not app.events.thread.is_alive()
        try:
            root.destroy()
        except tk.TclError:
            pass
