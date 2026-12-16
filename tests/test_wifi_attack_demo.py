import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest import mock

try:
    from scapy.all import Dot11, RadioTap
except ImportError:
    Dot11 = RadioTap = None

SPEC = importlib.util.spec_from_file_location(
    "wifi_attack_demo", Path(__file__).resolve().parents[1] / "tools" / "wifi_attack_demo.py"
)
demo = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo)


class Args:
    bssid = "02:11:22:33:44:55"
    sta = "02:aa:bb:cc:dd:ee"
    ssid = "WiFi-Sentinel-Demo"
    channel = 6
    base_channel = 6
    evil_channel = None
    security = "wpa2"
    reason = 7
    spread_bssid = False
    spread_sta = True
    target = "unicast"
    vary_ssid = False
    replay_frames = []


@unittest.skipIf(Dot11 is None, "scapy not installed in this interpreter")
class FrameTests(unittest.TestCase):
    def frames(self):
        args = Args()
        for name in ("beacon-flood", "probe-flood", "auth-flood", "assoc-flood",
                     "deauth-flood", "disas-flood", "evil-twin", "probe-spoof",
                     "bcast-deauth", "data-spoof", "bad-mac", "bssid-mismatch",
                     "eapol-inject", "dup-seq"):
            demo.apply(args, name)
            yield name, demo.SCENARIOS[name][0](args, 0)

    def test_radiotap_and_bound(self):
        for name, frame in self.frames():
            with self.subTest(name):
                self.assertIsInstance(frame, RadioTap)
                self.assertLessEqual(len(bytes(frame)), demo.MAX_FRAME)

    def test_bssid_reaches_sensor_filter(self):
        for name, frame in self.frames():
            with self.subTest(name):
                dot11 = frame[Dot11]
                addresses = {dot11.addr1, dot11.addr2, dot11.addr3}
                self.assertIn("02:11:22:33:44:55", addresses)

    def test_sequence_numbers_vary(self):
        args = Args()
        demo.apply(args, "deauth-flood")
        first = demo.deauth(args, 0)[Dot11].SC
        second = demo.deauth(args, 1)[Dot11].SC
        self.assertNotEqual(first, second)

    def test_station_macs_are_unicast(self):
        args = Args()
        demo.apply(args, "auth-flood")
        for seq in range(4):
            addr2 = demo.auth(args, seq)[Dot11].addr2
            self.assertEqual(int(addr2[:2], 16) & 1, 0)

    def test_live_monitor_drops_channel_changing_scenario(self):
        """evil-twin đổi sang kênh khác; app Live sẽ dừng với wrong_channel."""
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = demo.main(["--iface", "wlan0", "--bssid", "02:11:22:33:44:55",
                            "--count", "1", "--live-monitor", "--dry-run", "all"])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("bỏ evil-twin", text)
        self.assertIn("beacon-flood", text)
        self.assertNotIn("evil-twin seq", text)

    def test_live_monitor_rejects_channel_mismatch(self):
        """Card ở kênh khác kênh app đăng ký thì phải dừng, không phát mù."""
        with mock.patch.object(demo, "current_channel", return_value=11):
            with self.assertRaises(SystemExit) as caught:
                demo.verify_live_channel("wlan0", 6)
        self.assertIn("wrong_channel", str(caught.exception))

    def test_live_monitor_accepts_matching_channel(self):
        with mock.patch.object(demo, "current_channel", return_value=6):
            demo.verify_live_channel("wlan0", 6)

    def test_live_monitor_never_changes_channel(self):
        """Trong live-monitor, set_channel không được gọi dù tool có root."""
        with mock.patch.object(demo, "set_channel") as setter, \
             mock.patch.object(demo, "current_channel", return_value=6), \
             mock.patch.object(demo, "check_loopback", return_value=40), \
             mock.patch.object(demo.conf, "L2socket") as l2:
            l2.return_value.send = mock.Mock()
            l2.return_value.close = mock.Mock()
            demo.main(["--iface", "wlan0", "--bssid", "02:11:22:33:44:55",
                       "--channel", "6", "--count", "1", "--rate", "1000",
                       "--live-monitor", "beacon-flood"])
        setter.assert_not_called()

    def test_malformed_is_separate_group(self):
        self.assertIn("malformed-ie", demo.GROUPS["malformed"])
        self.assertFalse(any("malformed-ie" in names for name, names in demo.GROUPS.items()
                             if name != "malformed"))
        args = Args()
        demo.apply(args, "malformed-ie")
        self.assertEqual(len(bytes(demo.malformed_ie(args, 0))), 66)


if __name__ == "__main__":
    unittest.main()
