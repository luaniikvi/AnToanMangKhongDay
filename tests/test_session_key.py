"""Ephemeral test keys, synthetic PCAPs in memory, no live network operations."""

import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from backend.app.core.session_key import SessionKeys
from backend.app.core.wifi_audit import WirelessAudit
from backend.app.services.errors import ServiceError
from tests.network_fixtures import CLIENT_MAC, SERVER_MAC, protected_wifi

BSSID, DEVICE = SERVER_MAC.hex(":"), CLIENT_MAC.hex(":")


def encrypted_fixture(key, *, layered=False):
    try:
        return protected_wifi(key, layered=layered)
    except ImportError:
        # Optional system test helper, without publishing the key via argv,
        # environment, console, files or a network interface.
        if not Path("/usr/bin/python3").is_file():
            raise unittest.SkipTest("Test fixture requires cryptography")
        args = ["/usr/bin/python3", "-c",
                "import sys; from tests.network_fixtures import protected_wifi; "
                "sys.stdout.buffer.write(protected_wifi(sys.stdin.buffer.read(), "
                f"layered={layered!r}))"]
        result = subprocess.run(args, input=key, capture_output=True, timeout=15,
                                cwd=Path(__file__).resolve().parents[1])
        if result.returncode:
            if b"ModuleNotFoundError" in result.stderr and b"cryptography" in result.stderr:
                raise unittest.SkipTest("Test fixture requires cryptography")
            raise RuntimeError("Offline fixture generation failed") from None
        return result.stdout


@unittest.skipUnless(sys.platform == "linux" and hasattr(os, "memfd_create"), "Linux memfd required")
class SessionKeyTests(unittest.TestCase):
    def setUp(self):
        self.store = SessionKeys()
        self.addCleanup(self.store.close)
        self.options = dict(bssid=BSSID, device=DEVICE, key_type="tk", key=secrets.token_hex(16), authorized=True)

    def claim(self, **changes):
        receipt = self.store.issue(**{**self.options, **changes})
        item = self.store.claim(receipt["token"])
        self.addCleanup(item.close)
        return item

    def test_authorization_and_validation(self):
        for invalid in (
            {"bssid": "ff:ff:ff:ff:ff:ff"}, {"device": "missing"}, {"device": BSSID},
            {"key_type": "wep"}, {"key_type": "wpa-pwd"}, {"key": secrets.token_hex(17)},
            {"authorized": False}, {"authorized": 1}, {"key": " " * 32},
        ):
            with self.assertRaises(ServiceError) as caught:
                self.store.issue(**{**self.options, **invalid})
            self.assertNotIn(self.options["key"], str(caught.exception))

    def test_claim_expiry_and_clear(self):
        receipt = self.store.issue(**self.options)
        self.assertEqual(receipt["expires_in"], 120)
        self.assertEqual(set(receipt), {"token", "expires_in"})
        token = receipt["token"]
        item = self.store.claim(token)
        with self.assertRaises(ServiceError):
            self.store.claim(token)
        self.store.close()
        with self.assertRaises(ServiceError), item.profile():
            self.fail("A closed lease must not expose a profile")

    def test_timer_removes_unused_authorization(self):
        with patch("backend.app.core.session_key.TTL_SECONDS", .01):
            token = self.store.issue(**self.options)["token"]
        deadline = time.monotonic() + 2
        while self.store._pending and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertFalse(self.store._pending)
        with self.assertRaises(ServiceError):
            self.store.claim(token)

    def test_profile_and_scope(self):
        item = self.claim(key=secrets.token_hex(32))
        self.assertEqual(item.scope, dict(bssid=BSSID, device=DEVICE))
        frame = {"wlan.fc.type": "2", "wlan.fc.protected": "True", "wlan.bssid": BSSID,
                 "wlan.ta": DEVICE, "wlan.ra": BSSID}
        self.assertTrue(item.matches(frame))
        self.assertTrue(item.matches(dict(frame, **{"wlan.ta": BSSID, "wlan.ra": DEVICE})))
        for key, value in (("wlan.fc.type", "0"), ("wlan.fc.protected", "0"),
                           ("wlan.bssid", DEVICE), ("wlan.ra", "ff:ff:ff:ff:ff:ff"),
                           ("wlan.ta", "02:00:00:00:00:77")):
            self.assertFalse(item.matches({**frame, key: value}))
        with self.assertRaisesRegex(RuntimeError, "test cleanup"):
            with item.profile() as profile:
                folder = Path(profile["env"]["WIRESHARK_CONFIG_DIR"])
                self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
                self.assertTrue((folder / "80211_keys").is_symlink())
                fd, = profile["pass_fds"]
                self.assertEqual(os.readlink(folder / "80211_keys"), f"/proc/self/fd/{fd}")
                self.assertIn("memfd:", os.readlink(f"/proc/self/fd/{fd}"))
                self.assertEqual(os.fstat(fd).st_mode & 0o777, 0o600)
                self.assertNotIn(item._secret.decode(), str(profile))
                raise RuntimeError("test cleanup")
        self.assertFalse(folder.exists())
        with self.assertRaises(OSError):
            os.fstat(fd)
        item.close()
        self.assertFalse(item.matches(frame))

    @unittest.skipUnless(shutil.which("tshark"), "TShark required")
    def test_offline_ccmp_correct_and_unrelated_keys(self):
        key = secrets.token_bytes(16)
        content = encrypted_fixture(key)
        names = ("frame.number", "frame.protocols", "wlan.fc.type", "wlan.fc.protected",
                 "wlan.bssid", "wlan.ta", "wlan.ra", "ip.src", "dns.qry.name")
        args = ["tshark", "-n", "-o", "wlan.enable_decryption:TRUE", "-r", "-", "-T", "fields"]
        for name in names:
            args.extend(("-e", name))

        def read(item):
            with item.profile() as profile:
                result = subprocess.run(args, input=content, capture_output=True, timeout=15, **profile)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(len(result.stderr), 0)
            return dict(zip(names, result.stdout.decode().rstrip("\r\n").split("\t"), strict=True))

        unrelated, valid = self.claim(), self.claim(key=key.hex())
        before, after = read(unrelated), read(valid)
        self.assertTrue(valid.matches(before))
        self.assertFalse(before["ip.src"] or before["dns.qry.name"])
        self.assertEqual(after["ip.src"], "192.0.2.10")
        self.assertEqual(after["dns.qry.name"], "example.org")
        audit = WirelessAudit(valid.scope)
        audit.feed(before, after)
        self.assertEqual(audit.summary()["decrypted"], 1)
        self.assertEqual(audit.summary()["status"], "decrypted")


    @unittest.skipUnless(shutil.which("tshark"), "TShark required")
    def test_scoped_analyzer_and_original_awid_features(self):
        try:
            import pandas as pd
        except ImportError:
            self.skipTest("This integration test requires the project runtime")
        from backend.app.config import MODEL_FEATURE_COUNT
        from backend.app.core.file_analysis import FileAnalyzer
        from backend.app.core.multilayer import CaptureSession
        from backend.app.config import PROJECT_ROOT

        analyzer = FileAnalyzer()
        key = secrets.token_bytes(16)
        capture = encrypted_fixture(key, layered=True)
        work = PROJECT_ROOT / "work"
        work.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=work) as folder:
            source = Path(folder) / "scope.pcap"
            source.write_bytes(capture)

            def analyze(item=None):
                records = []
                session = CaptureSession(session_key=item, sink=records.append)
                run = analyzer.run(source, session=session)
                predict = analyzer.engine.predict_features
                with patch.object(analyzer.engine, "predict_features", wraps=predict) as wrapper:
                    list(run.iter_chunks())
                self.assertEqual(run.summary["status"], "complete")
                self.assertEqual(run.summary["wireless_samples"], 4)
                vectors = pd.concat([call.args[0] for call in wrapper.call_args_list])
                self.assertEqual(vectors.shape, (4, MODEL_FEATURE_COUNT))
                self.assertFalse(key.hex() in json.dumps([run.summary, records]))
                return run.summary, records, vectors

            baseline, _, original = analyze()
            wrong, _, unavailable = analyze(self.claim())
            correct, records, authorized = analyze(self.claim(key=key.hex()))
            pd.testing.assert_frame_equal(original, unavailable)
            pd.testing.assert_frame_equal(original, authorized)
            self.assertEqual(baseline["analysis_mode"], "wireless")
            self.assertEqual(wrong["network"]["wireless"]["status"], "unreadable")
            self.assertEqual(wrong["network"]["dns"]["queries"], 0)
            self.assertEqual(correct["analysis_mode"], "hybrid")
            audit = correct["network"]["wireless"]
            self.assertEqual(audit["networks"][0]["ssid"], "Sentinel-Test")
            self.assertEqual((audit["protected"], audit["decrypted"]), (2, 2))
            self.assertEqual(correct["network"]["dns"]["queries"], 1)
            observations = [p for batch in records for p in batch.get("packets", [])]
            self.assertIsNone(observations[1]["src_ip"])
            self.assertEqual(observations[2]["protocol"], "DNS")
            self.assertEqual(observations[3]["protocol"], "TLS")
            self.assertNotIn("tcp.payload", observations[3]["details"])
            self.assertNotIn("tls.app_data", observations[3]["details"])
            self.assertEqual(source.read_bytes(), capture)


if __name__ == "__main__":
    unittest.main()
