"""Local USB mode changes. All device operations are simulated."""
import os
import sys
import unittest
from unittest.mock import MagicMock, Mock, call, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
from PySide6.QtWidgets import QApplication

from desktop.wireless import Monitoring
from desktop.runtime import LocalRuntime
if sys.platform == 'linux':
    from desktop import wifi_mode_helper as helper


DEVICE = dict(name='wlan0', description='USB Wi-Fi', id='a' * 24)
RADIO = dict(usb=True, ifindex=4, phy=0, mode='managed')
NETWORK = dict(ssid='Test', bssid='02:00:00:00:00:01', interface_description='wlan0',
               channel=6, frequency_mhz=2437, connected=False)


def inventory(monitor=False):
    radio = dict(RADIO, mode='monitor', channel=6, frequency_mhz=2437) if monitor else RADIO
    return {'items': [DEVICE]}, {'items': [] if monitor else [NETWORK], 'radios': {'wlan0': radio}}


@unittest.skipUnless(sys.platform == 'linux', 'Linux USB controls')
class ModeSwitchTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.enterContext(patch('desktop.wireless.confirm', return_value=True))
        self.app = Mock()
        self.page = p = Monitoring(self.app)
        self.addCleanup(p.deleteLater)
        p.request = lambda key, fn, callback: callback(fn())
        self.app.api.get.return_value = {}
        p.discovery(inventory())
        p.network.setCurrentIndex(1)
        p.read_inventory = Mock()

    def test_button_round_trip_keeps_choice_and_never_starts_live(self):
        p = self.page
        p.read_inventory.side_effect = [inventory(True), inventory()]
        self.assertEqual(p.interface.currentData(), DEVICE)
        p.authorized.setChecked(True)
        p.ack.setChecked(True)
        p.mode_button.click()
        switch = self.app.host.switch_wifi_mode
        switch.assert_called_once_with(DEVICE, RADIO, 'monitor', 2437)
        self.assertEqual(p.mode_button.text(), 'Về Managed')
        # Switching the card mode does not change the destination BSSID, so the
        # operator does not have to tick the two boxes again.
        self.assertTrue(p.authorized.isChecked() and p.ack.isChecked())
        self.assertEqual(p.network.currentData()['bssid'], NETWORK['bssid'])
        self.assertIn('Lần đọc trước', p.network.currentText())
        p.mode_button.click()
        switch.assert_called_with(DEVICE, inventory(True)[1]['radios']['wlan0'], 'managed', 0)
        self.assertEqual(p.read_inventory.call_args_list,
                         [call(refresh=False, returning_usb=None), call(refresh=True, returning_usb='wlan0')])
        self.assertEqual(p.mode_button.text(), 'Chuyển sang Monitor')
        self.assertEqual(p.network.currentData(), NETWORK)
        self.app.api.request.assert_not_called()
        self.app.error.assert_not_called()

    def test_return_to_managed_waits_for_networkmanager_without_rescanning(self):
        devices, networks = inventory()
        empty = dict(networks, items=[], status='empty')
        ready = dict(networks, status='available')
        self.app.api.get.side_effect = [devices, empty, empty, ready]
        with patch('desktop.wireless.time.sleep') as sleep:
            result = Monitoring.read_inventory(self.page, returning_usb='wlan0')
        self.assertEqual(result, (devices, ready))
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual([c.kwargs['refresh'] for c in self.app.api.get.call_args_list
                          if c.args[0] == '/api/wifi/connection'], ['true', 'false', 'false'])

    def test_cancel_and_failed_refresh_unlock_the_window(self):
        p = self.page
        self.app.host.switch_wifi_mode.side_effect = RuntimeError('Hủy')
        p.read_inventory.side_effect = [inventory(), RuntimeError('USB')]
        for _ in range(2):
            p.mode_button.click()
            self.assertTrue(p.tabs.isEnabled())
            self.assertFalse(p.mode_changing)
            self.assertEqual(p.bssid.text(), NETWORK['bssid'])
        self.assertEqual(self.app.error.call_count, 2)
        self.assertFalse(p.mode_button.isEnabled())

    def test_switch_is_disabled_for_active_sessions_and_non_usb(self):
        p = self.page
        for session in ('live', 'replay'):
            p.states = {session: dict(active=True)}
            p.update_mode_button()
            self.assertFalse(p.mode_button.isEnabled())
        p.states = {}
        p.radios = {'wlan0': dict(RADIO, usb=False)}
        p.update_mode_button()
        self.assertFalse(p.mode_button.isEnabled())

    def test_stale_device_releases_reservation_before_authentication(self):
        host = LocalRuntime('.')
        host.app = host.server = host.thread = Mock()
        runtime = host.app.state.runtime
        runtime.streaming.diagnostics.interfaces.return_value = {'items': []}
        with patch('desktop.runtime._change_mode') as change, self.assertRaises(RuntimeError):
            host.switch_wifi_mode(DEVICE, RADIO, 'monitor', 2437)
        change.assert_not_called()
        runtime.jobs.release_stream.assert_called_once_with('desktop-wifi-mode')


@unittest.skipUnless(sys.platform == 'linux', 'Linux only')
class HelperTest(unittest.TestCase):
    def setUp(self):
        self.commands = []
        self.link = 'Not connected.'
        self.mode = 'managed'
        self.fail_frequency = False
        self.enterContext(patch.object(helper, 'check_device'))
        net = self.enterContext(patch.object(helper, 'NET', MagicMock()))
        (net / 'wlan0' / 'flags').read_text.return_value = '0x1003'
        self.enterContext(patch.object(helper, 'run', self.run_tool))

    def run_tool(self, tool, *args):
        self.commands.append((tool, *args))
        if tool == 'iw':
            if args[0] == 'phy':
                return '* monitor\n* 2437.0 MHz [6]\n* 5180 MHz [36] (disabled)'
            if args[2] == 'link':
                return self.link
            if args[2] == 'info':
                return f'type {self.mode}\nchannel 6 (2437.0 MHz)'
            if args[3] == 'type':
                self.mode = args[4]
            elif self.fail_frequency:
                raise RuntimeError('USB failure')
        if tool == 'nmcli':
            return 'running' if args[0] == '-t' else 'yes'
        return ''

    def test_reject_invalid_or_busy_device_before_modification(self):
        for name, freq in [('../wlan0', 2437), ('wlan0', 5180), ('wlan0', 2412)]:
            with self.assertRaises((ValueError, RuntimeError)):
                helper.change(name, 4, 0, 'monitor', freq)
        self.link = 'Connected'
        with self.assertRaisesRegex(RuntimeError, 'đang kết nối'):
            helper.change('wlan0', 4, 0, 'monitor', 2437)
        self.assertFalse(any('set' in args for args in self.commands))

    def test_rollback_restores_managed_and_networkmanager(self):
        self.fail_frequency = True
        with self.assertRaisesRegex(RuntimeError, 'Đã khôi phục'):
            helper.change('wlan0', 4, 0, 'monitor', 2437)
        self.assertEqual(self.mode, 'managed')
        self.assertEqual(self.commands[-1], ('nmcli', 'device', 'set', 'wlan0', 'managed', 'yes'))


@unittest.skipUnless(sys.platform == 'linux', 'Linux USB controls')
class StartOffersModeSwitchTest(unittest.TestCase):
    """Pressing Bắt đầu giám sát while the card is Managed asks for the switch."""

    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.app = Mock()
        self.app.api.get.return_value = dict(
            monitor_mode='supported', current_mode='managed',
            supported_link_types_current_mode=['EN10MB'], blockers=[], evidence={})
        self.page = p = Monitoring(self.app)
        self.addCleanup(p.deleteLater)
        self.addCleanup(p.close)
        self.done = []
        p.request = lambda key, fn, callback=None: self.done.append((key, fn, callback))
        p.read_inventory = Mock(return_value=inventory(monitor=True))
        p.discovery(inventory())
        self.done.clear()
        p.network.setCurrentIndex(1)
        self.done.clear()
        self.assertEqual(p.radios['wlan0']['mode'], 'managed')

    def run_request(self, wanted=None):
        for index, (key, fn, callback) in enumerate(self.done):
            if wanted and key != wanted:
                continue
            self.done.pop(index)
            result = fn()
            if callback:
                callback(result)
            return key
        raise AssertionError(f'{wanted} not queued; have {[k for k, _, _ in self.done]}')

    def test_declining_the_confirmation_leaves_everything_untouched(self):
        p = self.page
        p.authorized.setChecked(True)
        p.ack.setChecked(True)
        with patch('desktop.wireless.confirm', return_value=False) as ask:
            p.start_live()
        ask.assert_called_once()
        self.assertIn('Xác nhận đổi chế độ', ask.call_args.args[1])
        self.assertIn('sang Monitor', ask.call_args.args[2])
        self.app.host.switch_wifi_mode.assert_not_called()
        self.app.api.request.assert_not_called()
        self.assertEqual(p.radios['wlan0']['mode'], 'managed')
        self.assertTrue(p.authorized.isChecked() and p.ack.isChecked())

    def test_accepting_switches_the_mode_and_then_starts(self):
        p = self.page
        p.authorized.setChecked(True)
        p.ack.setChecked(True)
        with patch('desktop.wireless.confirm', return_value=True):
            p.start_live()
        self.assertIn('mode-switch', [key for key, _, _ in self.done])
        self.run_request('mode-switch')
        self.app.host.switch_wifi_mode.assert_called_once_with(DEVICE, RADIO, 'monitor', 2437)
        self.assertTrue(p.authorized.isChecked())
        self.assertTrue(p.ack.isChecked())
        # The start continues by itself, on the mode the refresh just verified.
        self.assertIn('start', [key for key, _, _ in self.done])
        self.run_request('start')
        body = self.app.api.request.call_args.args[-1]
        self.assertTrue(body['monitor_mode'])
        self.assertEqual(body['network_bssid'], NETWORK['bssid'])

    def test_missing_consent_is_reported_before_the_mode_prompt(self):
        p = self.page
        with patch('desktop.wireless.confirm') as ask:
            p.start_live()
        ask.assert_not_called()
        self.assertIn('quyền giám sát', str(self.app.error.call_args.args[0]))
        self.assertFalse([key for key, _, _ in self.done if key == 'mode-switch'])


@unittest.skipUnless(sys.platform == 'linux', 'Linux USB controls')
class ModeSwitchKeepsCaptureOptionsTest(unittest.TestCase):
    """The two checkboxes are preferences about the network, not the card."""

    @classmethod
    def setUpClass(cls):
        cls.qt = QApplication.instance() or QApplication([])

    def setUp(self):
        self.enterContext(patch('desktop.wireless.confirm', return_value=True))
        self.app = Mock()
        self.page = p = Monitoring(self.app)
        self.addCleanup(p.deleteLater)
        p.request = lambda key, fn, callback=None: callback(fn())
        self.app.api.get.return_value = {}
        p.discovery(inventory())
        p.network.setCurrentIndex(1)
        p.read_inventory = Mock(side_effect=[inventory(monitor=True), inventory()])

    def test_record_option_is_never_cleared(self):
        p = self.page
        p.record.setChecked(True)
        p.mode_button.click()
        self.assertTrue(p.record.isChecked())
        p.mode_button.click()
        self.assertTrue(p.record.isChecked())
        p.discovery(inventory())
        self.assertTrue(p.record.isChecked())

    def test_confirmations_survive_a_mode_round_trip(self):
        p = self.page
        p.authorized.setChecked(True)
        p.ack.setChecked(True)
        p.mode_button.click()
        self.assertTrue(p.authorized.isChecked() and p.ack.isChecked())
        p.mode_button.click()
        self.assertTrue(p.authorized.isChecked() and p.ack.isChecked())
