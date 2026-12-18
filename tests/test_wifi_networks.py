"""Network picker tests with synthetic NetworkManager results and no radio access."""
import os
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PySide6.QtCore import QPoint, QPointF, Qt
from PySide6.QtGui import QWheelEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from backend.app.services.capture_diagnostics import CaptureDiagnostics
from desktop.wireless import Monitoring


NAME = 'Nhà: A\\B'
LOW = fr'wlan0: :{NAME.encode().hex()}:02\:00\:00\:00\:00\:01:6:2437 MHz'
HIGH = fr'wlan0: :{NAME.encode().hex()}:02\:00\:00\:00\:00\:02:36:5180 MHz'


def networks(*lines):
    with patch('backend.app.services.capture_diagnostics.sys.platform', 'linux'), \
            patch('backend.app.services.capture_diagnostics.command',
                  return_value={'ok': True, 'output': '\n'.join(lines)}):
        return CaptureDiagnostics(None).connected_networks(include_available=True)


class NetworkPickerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def test_disconnected_duplicate_names_and_refresh(self):
        page = Monitoring(Mock())
        self.addCleanup(page.deleteLater)
        listing = {'items': []}
        page.discovery((listing, networks(LOW, HIGH, LOW)))
        self.assertEqual(page.network.count(), 3)  # prompt plus two radios
        self.assertEqual(page.bssid.text(), '')
        self.assertIn(NAME, page.network.itemText(1))
        self.assertIn('2,4 GHz', page.network.itemText(1))
        self.assertIn('5 GHz', page.network.itemText(2))
        page.network.setCurrentIndex(2)
        self.assertEqual(page.bssid.text(), '02:00:00:00:00:02')
        self.assertEqual(page.frequency.text(), '5180')
        page.authorized.setChecked(True)
        page.ack.setChecked(True)
        page.discovery((listing, networks(HIGH, LOW)))
        # HIGH keeps index 1 and the same BSSID was chosen, so both ticks hold.
        self.assertEqual(page.network.currentIndex(), 1)
        self.assertTrue(page.authorized.isChecked())
        self.assertTrue(page.ack.isChecked())
        page.discovery((listing, networks(LOW)))
        self.assertEqual(page.bssid.text(), '02:00:00:00:00:02')
        self.assertIn('Lần đọc trước', page.network.currentText())
        page.discovery((listing, networks()))
        self.assertEqual(page.frequency.text(), '5180')
        self.assertTrue(page.network.isEnabled())
        page.network.setCurrentIndex(0)
        self.assertFalse(page.bssid.text() or page.frequency.text())
        page.app.api.request.assert_not_called()

    def test_only_clicking_a_row_changes_the_selected_wifi(self):
        page = Monitoring(Mock())
        self.addCleanup(page.deleteLater)
        self.addCleanup(page.close)
        page.discovery(({'items': []}, networks(LOW, HIGH)))
        page.resize(1100, 750)
        page.show()
        self.qt.processEvents()
        combo = page.network
        view = combo.view()

        def point(row):
            return view.visualRect(combo.model().index(row, 0)).center()

        def wheel(widget, delta):
            pos = widget.rect().center()
            event = QWheelEvent(QPointF(pos), QPointF(widget.mapToGlobal(pos)), QPoint(),
                                QPoint(0, delta), Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier,
                                Qt.ScrollPhase.ScrollUpdate, False)
            self.qt.sendEvent(widget, event)
            return event.isAccepted()

        combo.showPopup()
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=point(1))
        self.assertEqual(combo.currentIndex(), 1)
        page.authorized.setChecked(True)
        combo.setFocus()
        for delta in (-120, 120):
            self.assertFalse(wheel(combo, delta))
            self.assertEqual(combo.currentIndex(), 1)
        QTest.keyClick(combo, Qt.Key.Key_Down)
        combo.showPopup()
        QTest.mouseMove(view.viewport(), point(2))
        wheel(view.viewport(), -120)
        QTest.keyClick(view, Qt.Key.Key_Return)
        QTest.keyClick(view, Qt.Key.Key_Escape)
        self.assertFalse(view.isVisible())
        self.assertTrue(page.authorized.isChecked())
        self.assertEqual((combo.currentIndex(), page.bssid.text(), page.frequency.text()),
                         (1, '02:00:00:00:00:01', '2437'))
        combo.showPopup()
        QTest.mouseClick(view.viewport(), Qt.MouseButton.LeftButton, pos=point(2))
        self.assertEqual((combo.currentIndex(), page.bssid.text(), page.frequency.text()),
                         (2, '02:00:00:00:00:02', '5180'))
        self.assertFalse(page.authorized.isChecked())

    def test_hidden_and_unreadable_names_are_distinct_from_bad_records(self):
        result = networks(r'wlan0: ::02\:00\:00\:00\:00\:03:11:2462 MHz',
                          r'wlan0:*:ff:02\:00\:00\:00\:00\:04:1:2412 MHz', 'bad row')
        hidden, binary = result['items']
        self.assertEqual(hidden['ssid'], '')
        self.assertEqual((binary['ssid'], binary['ssid_encoding']), ('ff', 'hex'))
        self.assertTrue(binary['connected'])
        self.assertEqual(len(result['errors']), 1)
        self.assertEqual(networks()['status'], 'empty')
        self.assertEqual(networks('bad row')['status'], 'unavailable')

    def test_monitor_rename_preserves_list_without_claiming_a_fresh_connection(self):
        page = Monitoring(Mock())
        self.addCleanup(page.deleteLater)
        diag = CaptureDiagnostics(None)
        radio = {'ok': True, 'output': 'phy#0\n Interface wlan0\n type managed'}
        monitor = {'ok': True, 'output': 'phy#0\n Interface capture0\n type monitor\n channel 10 (2457 MHz)'}
        stopped = {'ok': False, 'code': 'tool_failed', 'error': 'NetworkManager is not running.'}
        empty = {'ok': True, 'output': ''}
        with patch('backend.app.services.capture_diagnostics.sys.platform', 'linux'), \
                patch('backend.app.services.capture_diagnostics.command') as command:
            command.side_effect = [radio, {'ok': True, 'output': LOW.replace(': :', ':*:')+'\n'+HIGH},
                                   monitor, stopped, monitor, empty, radio, empty]
            first, cached, repeated, restored = [diag.connected_networks(True) for _ in range(4)]
        self.assertEqual(cached['status'], 'cached')
        self.assertEqual(cached['cached_at'], first['observed_at'])
        self.assertTrue(first['items'][0]['connected'])
        self.assertIsNone(cached['items'][0]['connected'])
        self.assertEqual(repeated['items'], cached['items'])
        self.assertFalse(restored['items'])
        first['radios']['wlan0']['usb'] = True
        cached['radios']['capture0']['usb'] = True
        page.discovery(({'items': [dict(name='wlan0', id='old', description='wlan0')]}, first))
        page.interface.setCurrentIndex(1)
        page.network.setCurrentIndex(1)
        page.authorized.setChecked(True)
        page.ack.setChecked(True)
        page.discovery(({'items': [dict(name='capture0', id='new', description='capture0')]}, cached))
        self.assertEqual(page.interface.currentData()['id'], 'new')
        self.assertEqual(page.network.count(), 3)
        self.assertIn('Lần đọc trước', page.network.currentText())
        self.assertNotIn('Đang kết nối', page.network.currentText())
        self.assertEqual(page.bssid.text(), '02:00:00:00:00:01')
        self.assertEqual(page.frequency.text(), '2437')
        self.assertIn('kênh 10', page.network_note.text())
        self.assertIn('kênh 6', page.network_note.text())
        # Swapping the capture card keeps the same BSSID, so both ticks hold.
        self.assertTrue(page.authorized.isChecked() and page.ack.isChecked())

    def test_refresh_retries_the_os_list_only_when_a_managed_radio_exists(self):
        managed = {'ok': True, 'output': 'phy#0\n Interface wlan0\n type managed'}
        monitor = {'ok': True, 'output': 'phy#0\n Interface wlan0mon\n type monitor'}
        available = {'ok': True, 'output': LOW + '\n' + HIGH}
        denied = {'ok': False, 'code': 'tool_failed'}
        diag = CaptureDiagnostics(None)
        with patch('backend.app.services.capture_diagnostics.sys.platform', 'linux'), \
                patch('backend.app.services.capture_diagnostics.command') as command:
            command.side_effect = [managed, denied, available, monitor, denied]
            fallback = diag.connected_networks(True, refresh=True)
            cached = diag.connected_networks(True, refresh=True)
        self.assertEqual([call.args[0][-1] for call in command.call_args_list if call.args[0][0]=='nmcli'],
                         ['yes', 'no', 'no'])
        self.assertEqual(len(fallback['items']), 2)
        self.assertIn('Không thể làm mới', fallback['message'])
        self.assertEqual(cached['status'], 'cached')
        self.assertFalse(cached['scan_performed'])

    def test_history_never_replaces_wifi_and_manual_input_survives_empty_refresh(self):
        page = Monitoring(Mock())
        self.addCleanup(page.deleteLater)
        listing = {'items': [dict(name=n, id=n, description=n) for n in ('a', 'b')]}
        radios = {n: {'mode': 'monitor', 'phy': i} for i,n in enumerate(('a','b'))}
        unavailable = {'items': [], 'radios': radios, 'status': 'unavailable'}
        last = {'last_used_at': '2026-01-02T03:04:00+00:00', 'bssid': '02:00:00:00:00:11', 'last_channel': 11}
        page.discovery((listing, dict(unavailable, recent_live=[last])))
        self.assertIsNone(page.interface.currentData())
        self.assertFalse(page.bssid.text())
        self.assertEqual(page.network.count(), 1)
        self.assertFalse(page.network.isEnabled())
        self.assertNotIn('Live', page.network.currentText())
        page.bssid.insert('02:00:00:00:00:12')
        page.discovery((listing, unavailable))
        self.assertEqual(page.bssid.text(), '02:00:00:00:00:12')
        page.discovery((listing, networks(LOW, HIGH)))
        self.assertTrue(page.network.isEnabled())
        self.assertEqual(page.network.count(), 3)


class WifiPageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.app = Mock()
        self.page = p = Monitoring(self.app)
        p.request = lambda key, fn, callback=None: (callback or p.received)(fn())
        self.item = dict(name='wlan0', description='wlan0', id='a'*24)
        self.listing = ({'items': [self.item]}, {'items': [], 'radios': {'wlan0': {'usb': True, 'mode': 'managed'}}})
        self.app.api.get.side_effect = [*self.listing, dict(
            monitor_mode='supported', current_mode='managed',
            supported_link_types_current_mode=['EN10MB'])]
        p.discover()
        p.interface.setCurrentIndex(1)
        self.addCleanup(p.deleteLater)

    def test_diagnostics(self):
        self.assertEqual(self.page.interface.currentText(), 'wlan0')
        for word in ['managed', 'EN10MB', 'hỗ trợ Monitor Mode']:
            self.assertIn(word, self.page.diagnostic.text())

    def test_invalid_input(self):
        p = self.page
        p.live_start.click()
        p.bssid.setText('02:00:00:00:00:01')
        p.live_start.click()
        self.assertEqual(self.app.error.call_count, 2)
        self.app.api.request.assert_not_called()

    def test_refresh_keeps_ack_for_the_same_destination(self):
        page = self.page
        page.network.addItem("Mạng Wi-Fi", dict(ssid="wifi", bssid="02:00:00:00:00:01",
                                                interface_description="wlan0", frequency_mhz=2437))
        page.network.setCurrentIndex(1)
        page.ack.setChecked(True)
        page.authorized.setChecked(True)
        self.app.api.get.side_effect = [dict(current_mode="managed")]
        page.discovery(self.listing)
        self.assertTrue(page.ack.isChecked())
        self.assertTrue(page.authorized.isChecked())
        self.assertEqual(page.bssid.text(), "02:00:00:00:00:01")

    def test_new_bssid_withdraws_consent_to_monitor(self):
        page = self.page
        page.network.addItem("Mạng thứ hai", dict(ssid="other", bssid="02:00:00:00:00:02",
                                                  interface_description="wlan0", frequency_mhz=5180))
        page.network.setCurrentIndex(1)
        self.assertEqual(page.bssid.text(), "02:00:00:00:00:02")
        page.authorized.setChecked(True)
        page.ack.setChecked(True)
        page.network.setCurrentIndex(0)
        self.assertFalse(page.authorized.isChecked())
        self.assertTrue(page.ack.isChecked())
        self.assertEqual(page.bssid.text(), "")

    def test_controls(self):
        p = self.page
        p.radios['wlan0']['mode'] = 'monitor'
        idle = dict(status='idle', active=False)
        live = dict(status='running', active=True, session_id='test', packet_rate=3.5)
        self.app.api.get.side_effect = [live, idle, {'items': []}, idle, idle, {'items': []}]
        p.bssid.setText('02:00:00:00:00:01')
        p.authorized.setChecked(True)
        p.ack.setChecked(True)
        p.live_start.click()
        self.assertTrue(p.live_stop.isEnabled())
        self.assertFalse(p.live_start.isEnabled())
        self.assertEqual(p.chart.values, [3.5])
        p.live_stop.click()
        self.app.api.request.assert_called_with('POST', '/api/capture/stop', {'session_id':'test'})
        self.assertTrue(p.live_start.isEnabled())
        self.assertFalse(p.live_stop.isEnabled())

    def test_early_failure(self):
        idle = dict(status='idle', active=False)
        failed = dict(status='failed', active=False, error=dict(code='unsupported_tshark', message='unsupported'))
        self.page.received((failed, idle, {'items': []}))
        self.assertIn('5.0.x', self.page.live_error.text())
        self.assertFalse(self.page.live_error.isHidden())
        self.page.received((idle, idle, {'items': []}))
        self.assertTrue(self.page.live_error.isHidden())

    def test_dumpcap_rejection(self):
        idle = dict(status='idle', active=False)
        failed = dict(status='failed', active=False, error=dict(code='monitor_unsupported', message='original'))
        self.page.received((failed, idle, {'items': []}))
        self.assertIn('Dumpcap từ chối', self.page.live_error.text())
        self.assertIn('original', self.page.status.text())
        self.assertFalse(self.page.live_stop.isEnabled())


class RecordingNameTests(unittest.TestCase):
    def test_filename_and_persisted_identity(self):
        from datetime import datetime
        from pathlib import Path
        import struct
        from tempfile import TemporaryDirectory

        from backend.app.config import PROJECT_ROOT
        from backend.app.database.store import Store
        from backend.app.server_config import ServerConfig
        from backend.app.services.recordings import Recordings, live_filename
        from backend.app.services.storage import Storage

        start = datetime.fromisoformat('2026-12-16T00:15:30+07:00')
        bssid = '02:00:00:00:00:01'
        suffix = '_2026-12-16_00-15-30.pcap'
        self.assertEqual(live_filename(None, bssid, start), '02_00_00_00_00_01' + suffix)
        self.assertEqual(live_filename(NAME, bssid, start), 'Nhà_ A_B' + suffix)
        self.assertEqual(live_filename('UTE_WIFI', bssid, start), 'UTE_WIFI' + suffix)
        root = PROJECT_ROOT / 'work'
        root.mkdir(exist_ok=True)
        directory = TemporaryDirectory(dir=root)
        self.addCleanup(directory.cleanup)
        config = ServerConfig(runtime_dir=Path(directory.name))
        storage = Storage(config)
        db = Store(config)
        db.start()
        self.addCleanup(db.close)
        recordings = Recordings(config, db, storage)
        # A structural fixture for file registration only. No radio or inference.
        content = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105)
        content += struct.pack('<IIII', 1, 0, 24, 24) + bytes(24)

        def lease():
            item = storage.acquire('original.pcap', 'pcap', len(content))
            storage.append(item, content)
            storage.finish(item)
            return item

        original = recordings.register(lease())
        existing = storage.captures / ('UTE_WIFI' + suffix)
        existing.write_bytes(b'preserve')
        for serial in (2, 3):
            key = str(serial)
            db.write('create_job', dict(id=key, filename='pending', kind='pcap', source_bytes=0,
                                        input_path=None, csv_layout='awid', settings={}, mode='live'))
            db.write('start', dict(id=key))
            stamp = '2026-12-15T17:15:36.123+00:00'
            record = dict(source_row=1, source_timestamp='1', timestamp=stamp, class_id=1,
                          predicted_label='flooding', prediction_score=.95, status='predicted',
                          available_features=75, feature_coverage=1, expected_class_id=None,
                          class_probabilities=None)
            db.write('append_batch', dict(id=key, records=[record], networks=[[bssid, 'UTE_WIFI', True]],
                                         progress={}, model_checksum='a', feature_schema_checksum='b'))
            source = recordings.register(lease(), 'application_live_capture', dict(
                capture_job_id=key, network_scope_bssid=bssid, capture_started_at=start.isoformat()))
            filename = f'UTE_WIFI_2026-12-16_00-15-30_{serial}.pcap'
            self.assertEqual(source['filename'], filename)
            db.write('finish', dict(id=key, status='complete', summary={}))
            self.assertEqual(db.read('job', {'id': key})['filename'], filename)
            self.assertEqual(db.read('session', {'id': key})['name'], filename)
            sessions = db.read('jobs', dict(session_list=True, q='ute_wifi'))
            session = next(item for item in sessions['items'] if item['id'] == key)
            self.assertEqual((session['filename'], session['ssid']), (filename, 'UTE_WIFI'))
            local = datetime.fromisoformat(session['session_at']).astimezone()
            term = local.strftime('%d/%m/%Y %H:%M:%S')
            matches = db.read('jobs', dict(session_list=True, q=term))
            self.assertIn(key, [item['id'] for item in matches['items']])
            filters = dict(job_id=key, include_filename=True, q='ute_wifi', by_detection=True)
            detection = db.read('detections', filters)['items'][0]
            self.assertEqual(detection['filename'], filename)
            db.write('alert_create', dict(id=key, detection_id=detection['id'], title='Test',
                                          note='Test', severity='low'))
            alert = db.read('alerts', filters)['items'][0]
            self.assertEqual((alert['filename'], alert['detected_at']), (filename, stamp))
            pinned = recordings.pin(source['id'])
            self.assertEqual(Path(pinned['path']), storage.captures / filename)
            self.assertEqual(Path(pinned['path']).read_bytes(), content)
            recordings.unpin(source['id'])
        recordings.recover()
        self.assertEqual(existing.read_bytes(), b'preserve')
        self.assertEqual(recordings.pin(original['id'])['filename'], 'original.pcap')
        recordings.unpin(original['id'])
        recordings.remove(source['id'])
        self.assertFalse((storage.captures / filename).exists())
        self.assertEqual(existing.read_bytes(), b'preserve')


class SessionDeletionTests(unittest.TestCase):
    def setUp(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from backend.app.config import PROJECT_ROOT
        from backend.app.database.store import Store
        from backend.app.server_config import ServerConfig
        from backend.app.services.recordings import Recordings
        from backend.app.services.reports import Reports
        from backend.app.services.storage import Storage, SessionDeletion

        work = PROJECT_ROOT / "work"
        work.mkdir(exist_ok=True)
        directory = TemporaryDirectory(dir=work)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        config = ServerConfig(runtime_dir=self.root / "private")
        self.db = Store(config)
        self.db.start()
        self.addCleanup(self.db.close)
        self.storage = Storage(config)
        self.recordings = Recordings(config, self.db, self.storage)
        self.reports = Reports(config, self.db, self.storage, Mock())
        self.service = SessionDeletion(self.db, self.storage, self.recordings, self.reports)

    def job(self, mode="offline", source=None):
        import uuid
        key = uuid.uuid4().hex
        self.db.write("create_job", dict(id=key, filename="same.pcap", kind="pcap", source_bytes=0,
                                         input_path=None, csv_layout="awid", settings={}, mode=mode, source_id=source))
        self.db.write("start", {"id": key})
        return key

    def finish(self, key, **fields):
        self.db.write("finish", dict(id=key, status="complete", summary=fields))

    def report(self, key, fmt="csv"):
        from pathlib import Path
        report = self.reports.create(key, "threat_events", fmt)
        return Path(self.db.read("report_private", {"id": report["id"]})["path"])

    def test_shared_capture_alerts_reports_and_original(self):
        import struct
        import uuid
        import sqlite3
        from contextlib import closing
        key = self.job("live")
        bssid = "02:00:00:00:00:01"
        record = dict(source_row=1, source_timestamp="1", timestamp="2026-12-15T17:00:00+00:00",
                      class_id=1, predicted_label="flooding", prediction_score=.95, status="predicted",
                      available_features=75, feature_coverage=1, expected_class_id=None, class_probabilities=None)
        self.db.write("append_batch", dict(id=key, records=[record], networks=[[bssid, "Office", True]],
                                          progress={}, model_checksum="a", feature_schema_checksum="b"))
        data = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105)
        data += struct.pack("<IIII", 1, 0, 24, 24) + bytes(24)
        lease = self.storage.acquire("same.pcap", "pcap", len(data))
        self.storage.append(lease, data)
        self.storage.finish(lease)
        source = self.recordings.register(lease, "application_live_capture",
            dict(capture_job_id=key, network_scope_bssid=bssid, capture_started_at="2026-12-15T17:00:00+00:00"))
        capture = self.storage.captures / source["filename"]
        external = self.root / source["filename"]
        external.write_bytes(data)
        self.finish(key, recording_id=source["id"], samples=1, predicted_samples=1,
                    class_counts=dict(normal=0, flooding=1, impersonation=0, injection=0))
        detection = self.db.read("detections", dict(job_id=key))["items"][0]
        self.db.write("alert_create", dict(id=uuid.uuid4().hex, detection_id=detection["id"],
                                          title="Test", note="Test", severity="high"))
        reports = [self.report(key, fmt) for fmt in ("csv", "pdf", "xlsx")]
        temp = reports[0].with_suffix(".part")
        temp.write_bytes(b"partial")
        replay = self.job("replay", source["id"])
        unrelated = self.job()
        self.finish(unrelated)
        keep = self.report(unrelated)
        result = self.service.delete({key, replay})
        self.assertEqual(result["deleted"], [key])
        self.assertEqual(result["skipped"], [replay])
        self.assertTrue(capture.exists())
        self.assertTrue(keep.exists())
        self.assertFalse(any(path.exists() for path in [*reports, temp]))
        with closing(sqlite3.connect(self.db.path)) as conn:
            for table in ["alerts", "alert_actions", "detections", "frame_networks", "capture_networks", "threat_state"]:
                self.assertEqual(conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0, table)
            self.assertEqual(conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(conn.execute("SELECT count(*) FROM analysis_sessions").fetchone()[0], 2)
        self.finish(replay, source_id=source["id"])
        self.service.delete({replay, unrelated})
        self.assertEqual(self.db.read("dashboard")["completed_sessions"], 0)
        self.assertEqual(self.db.read("sources")["total"], 0)
        self.assertFalse(capture.exists() or keep.exists())
        self.assertEqual(external.read_bytes(), data)

    def test_rollback_and_recovery(self):
        import uuid
        from backend.app.services.errors import ServiceError
        key = self.job()
        self.finish(key)
        path = self.report(key)
        original = path.read_bytes()
        self.storage.pin(path)
        with self.assertRaises(ServiceError):
            self.service.delete({key})
        self.storage.unpin(path)
        write = self.db.write
        def fail(op, data):
            if op == "commit_delete":
                raise ServiceError("database_busy", "test", 503)
            return write(op, data)
        with patch.object(self.db, "write", side_effect=fail), self.assertRaises(ServiceError):
            self.service.delete({key})
        self.assertEqual(path.read_bytes(), original)
        self.assertIsNone(self.db.read("pending_delete"))
        for committed in (False, True):
            token = uuid.uuid4().hex
            plan = write("prepare_delete", {"ids": [key], "token": token})["plan"]
            self.service._move_files(dict(plan=plan, token=token), prepare=True)
            self.assertFalse(path.exists())
            if committed:
                write("commit_delete", {"token": token})
            self.service.recover()
            self.assertEqual(path.exists(), not committed)
            self.assertIsNone(self.db.read("pending_delete"))
            self.assertEqual(list(self.storage.reports.glob("*.part")), [])

    def test_retry_after_unlink_failure_and_reject_symlink(self):
        from pathlib import Path
        from backend.app.services.errors import ServiceError
        key = self.job()
        self.finish(key)
        path = self.report(key)
        outside = self.root / "original.csv"
        path.rename(outside)
        try:
            path.symlink_to(outside)
        except OSError:
            self.skipTest("Symlinks unavailable")
        with self.assertRaises(ServiceError):
            self.service.delete({key})
        self.assertTrue(outside.is_file())
        self.assertEqual(self.db.read("job", {"id": key})["status"], "complete")
        path.unlink()
        path.write_bytes(outside.read_bytes())
        with patch.object(Path, "unlink", side_effect=PermissionError()):
            result = self.service.delete({key})
        self.assertTrue(result["cleanup_pending"])
        self.assertEqual(self.db.read("reports")["total"], 0)
        self.assertTrue(self.db.read("pending_delete")["committed"])
        self.service.retry_cleanup()
        self.assertIsNone(self.db.read("pending_delete"))
        self.assertEqual(list(self.storage.reports.iterdir()), [])
        self.assertTrue(outside.is_file())
