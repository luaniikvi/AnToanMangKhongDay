"""Wireless metadata only. No network credentials, adapters or cryptographic operations."""

import json
import unittest

from backend.app.core.wifi_audit import WirelessAudit, advertisement


BSSID = "02:00:00:00:00:53"
DEVICE = "02:00:00:00:00:10"


def beacon(**fields):
    return {
        "frame.number": "1", "wlan.fc.type": "0", "wlan.fc.subtype": "8",
        "wlan.bssid": BSSID, "wlan.ssid": "74657374", "wlan.fixed.capabilities.privacy": "1",
        "wlan.wfa.ie.wpa.version": "", "wlan.rsn.version": "", **fields,
    }


def data(number, **fields):
    return {
        "frame.number": str(number), "wlan.fc.type": "2", "wlan.fc.subtype": "8",
        "wlan.bssid": BSSID, "wlan.sa": DEVICE, "wlan.ta": DEVICE, "wlan.ra": BSSID, "wlan.fc.protected": "1",
        "frame.protocols": "radiotap:wlan_radio:wlan:data", **fields,
    }


class AuditTests(unittest.TestCase):
    def test_open_and_wep_require_evidence(self):
        self.assertEqual(advertisement(beacon(**{"wlan.fixed.capabilities.privacy": "0"}))["security"], "Open")
        audit = WirelessAudit()
        audit.feed(beacon())
        self.assertEqual(audit.summary()["networks"][0]["security"], "WEP?")
        audit.feed(data(2, **{"wlan.wep.iv": "0x123456"}))
        self.assertEqual(audit.summary()["networks"][0]["security"], "WEP")
        self.assertNotIn("123456", json.dumps(audit.summary()))

    def test_wpa_transition_sae_and_owe(self):
        old = advertisement(beacon(**{
            "wlan.wfa.ie.wpa.version": "1", "wlan.wfa.ie.wpa.ucs.type": "2",
            "wlan.wfa.ie.wpa.akms.type": "2",
        }))
        self.assertEqual((old["security"], old["akm"], old["ciphers"]), ("WPA", ["PSK"], ["TKIP"]))
        for key, name in (("2", "WPA2"), ("2,8", "WPA2/WPA3"), ("8", "WPA3"), ("18", "OWE")):
            item = advertisement(beacon(**{
                "wlan.rsn.version": "1", "wlan.rsn.akms.type": key,
                "wlan.rsn.pcs.type": "4,8", "wlan.rsn.capabilities.mfpc": "True",
                "wlan.rsn.capabilities.mfpr": "1",
            }))
            self.assertEqual((item["security"], item["pmf"]), (name, "required"))
            self.assertEqual(item["ciphers"], ["CCMP-128", "GCMP-128"])
        vendor = advertisement(beacon(**{
            "wlan.rsn.version": "1", "wlan.rsn.akms.type": "8", "wlan.rsn.akms.oui": "0x112233",
        }))
        self.assertEqual(vendor["security"], "RSN")

    def test_authentication_follows_observed_akm(self):
        for value, expected in (("2", ["Personal"]), ("1", ["Enterprise"]), ("12", ["Enterprise"]),
                                ("8", ["Personal"]), ("2,5", ["Personal", "Enterprise"]), ("18", [])):
            ap = advertisement(beacon(**{"wlan.rsn.version": "1", "wlan.rsn.akms.type": value}))
            self.assertEqual(ap["authentication"], expected)

    def test_no_data_or_incomplete_beacon(self):
        audit = WirelessAudit()
        audit.feed({"frame.protocols": "eth:ip:tcp"})
        self.assertEqual(audit.summary()["status"], "not_applicable")
        audit.feed(beacon(**{"frame.cap_len": "20", "frame.len": "150"}))
        audit.feed(data(2, **{"wlan.fc.subtype": "12"}))
        self.assertEqual(audit.summary()["networks"], [])
        self.assertEqual(audit.summary()["status"], "no_protected_data")
        self.assertIsNone(audit.summary()["success_rate"])

    def test_scope_and_two_pass_alignment(self):
        with self.assertRaises(ValueError):
            WirelessAudit({"bssid": "ff:ff:ff:ff:ff:ff"})
        audit = WirelessAudit({"bssid": BSSID, "device": DEVICE, "credential": "ignored"})
        audit.feed(data(1, **{"wlan.bssid": "02:00:00:00:00:52"}))
        audit.feed(data(2, **{"wlan.ta": "02:00:00:00:00:11"}))
        audit.feed(data(3))
        self.assertEqual(audit.summary()["status"], "not_requested")
        audit.feed(data(4), data(5, **{"frame.protocols": "wlan:llc:ip:udp"}))
        self.assertEqual(audit.summary()["status"], "unreadable")
        audit.feed(data(5), data(5, **{"frame.protocols": "wlan:llc:ip:tcp:tls"}))
        audit.feed(data(6, **{"wlan.fc.protected": "0", "frame.protocols": "wlan:llc:ip:tcp:tls"}))
        result = audit.summary()
        self.assertEqual(result["status"], "partial")
        self.assertEqual((result["data_frames"], result["protected"], result["readable"]), (4, 3, 2))
        self.assertEqual((result["unreadable"], result["decrypted"]), (2, 1))
        self.assertEqual(result["success_rate"], 1 / 3)
        self.assertNotIn("credential", json.dumps(result))


if __name__ == "__main__":
    unittest.main()
