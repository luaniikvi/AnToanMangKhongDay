"""Deterministic address rules: each assertion must trace to two observed frames."""

import unittest

from backend.app.core.identity_rules import (
    MAX_BSSIDS,
    MAX_FINDINGS,
    IdentityRules,
    _same_vendor,
)


def advert(bssid, ssid, channel="6", security="Privacy=1 · RSN=1", ess="1", subtype="8"):
    return {
        "wlan.fc.type": "0",
        "wlan.fc.subtype": subtype,
        "wlan.fixed.capabilities.ess": ess,
        "wlan.bssid": bssid,
        "wlan.ssid": ssid,
        "wlan.ds.current_channel": channel,
        "_security": security,
    }


def rules_of(findings):
    return [finding["rule"] for finding in findings]


class AddressShapeTests(unittest.TestCase):
    def test_vendor_is_the_first_three_octets(self):
        self.assertTrue(_same_vendor("20:be:b4:ba:b9:7f", "20:be:b4:ba:b9:8e"))
        self.assertFalse(_same_vendor("20:be:b4:ba:b9:7f", "22:be:b4:4a:b9:7f"))
        self.assertFalse(_same_vendor("malformed", "20:be:b4:ba:b9:7f"))


class IdentityRuleTests(unittest.TestCase):
    def test_single_advertisement_asserts_nothing(self):
        rules = IdentityRules()
        self.assertEqual(rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family"), 1), [])
        self.assertEqual(rules.snapshot()["findings"], [])

    def test_same_ssid_other_vendor_same_channel_is_flagged(self):
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", channel="6"), 1)
        found = rules.feed(advert("02:11:22:33:44:55", "Hang Family", channel="6"), 2)
        self.assertEqual(rules_of(found), ["SSID_TWIN_SAME_CHANNEL"])
        self.assertEqual(found[0]["severity"], "high")
        self.assertEqual(found[0]["class_id"], 2)
        self.assertEqual(found[0]["expected"], "20:be:b4:ba:b9:7f")

    def test_dual_band_radio_is_not_flagged(self):
        """Same SSID on another channel is a 2.4/5 GHz pair, not an evil twin."""
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", channel="6"), 1)
        self.assertEqual(rules.feed(advert("02:11:22:33:44:55", "Hang Family", channel="52"), 2), [])

    def test_multi_bssid_router_same_vendor_is_not_flagged(self):
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", channel="6"), 1)
        self.assertEqual(rules.feed(advert("20:be:b4:ba:b9:8e", "Hang Family", channel="6"), 2), [])

    def test_bssid_advertising_two_ssids(self):
        rules = IdentityRules()
        rules.feed(advert("fc:b4:d6:5e:c6:e8", "Nhat Phat Tokyo"), 1)
        found = rules.feed(advert("fc:b4:d6:5e:c6:e8", "FLOODTEST", subtype="5"), 2)
        self.assertIn("BSSID_MULTIPLE_SSIDS", rules_of(found))
        self.assertEqual(found[0]["severity"], "medium")

    def test_security_downgrade_outranks_a_plain_change(self):
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security="Privacy=1 · RSN=1 · AKM=2"), 1)
        found = rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security="Privacy=1"), 2)
        change = next(f for f in found if f["rule"] == "BSSID_SECURITY_CHANGED")
        self.assertEqual(change["severity"], "high")
        self.assertTrue(change["evidence"]["security_downgrade"])

    def test_security_upgrade_is_not_a_downgrade(self):
        """WEP to WPA2 on the same BSSID is a configuration change, not an attack."""
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security="Privacy=1"), 1)
        found = rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security="Privacy=1 · RSN=1"), 2)
        change = next(f for f in found if f["rule"] == "BSSID_SECURITY_CHANGED")
        self.assertEqual(change["severity"], "medium")
        self.assertFalse(change["evidence"]["security_downgrade"])

    def test_open_network_under_a_wpa2_name_is_a_downgrade(self):
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security="Privacy=1 · RSN=1"), 1)
        found = rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security="Privacy=0"), 2)
        change = next(f for f in found if f["rule"] == "BSSID_SECURITY_CHANGED")
        self.assertEqual(change["severity"], "high")

    def test_unobserved_security_is_not_an_open_network(self):
        """An empty security string means no fields were seen, so nothing is asserted."""
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security="Privacy=1 · RSN=1"), 1)
        found = rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", security=""), 2)
        self.assertNotIn("BSSID_SECURITY_CHANGED", rules_of(found))

    def test_channel_move_is_low_severity(self):
        rules = IdentityRules()
        rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", channel="6"), 1)
        found = rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", channel="11"), 2)
        self.assertEqual(rules_of(found), ["BSSID_CHANNEL_MOVED"])
        self.assertEqual(found[0]["severity"], "low")

    def test_probe_request_and_non_ess_are_ignored(self):
        rules = IdentityRules()
        # Probe request states a wanted SSID and claims no network.
        self.assertEqual(rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", subtype="4"), 1), [])
        self.assertEqual(rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family", ess="0"), 2), [])
        self.assertEqual(rules.feed(advert("20:be:b4:ba:b9:7f", "Hang Family"), 3), [])
        counters = rules.snapshot()["counters"]
        self.assertEqual(counters["advertisements"], 1)
        self.assertEqual(counters["ignored_non_advertisement"], 2)

    def test_repeated_observation_does_not_duplicate_a_finding(self):
        """A second beacon with the same facts restates the finding, not a new one."""
        rules = IdentityRules()
        rules.feed(advert("fc:b4:d6:5e:c6:e8", "Nhat Phat Tokyo"), 1)
        first = rules.feed(advert("fc:b4:d6:5e:c6:e8", "FLOODTEST"), 2)
        again = rules.feed(advert("fc:b4:d6:5e:c6:e8", "FLOODTEST"), 3)
        self.assertEqual(len(first), 1)
        self.assertEqual(again, [])
        self.assertEqual(rules.snapshot()["counters"]["findings"], 1)

    def test_state_is_bounded(self):
        rules = IdentityRules()
        for index in range(MAX_BSSIDS + 8):
            rules.feed(advert(f"02:00:00:{index >> 16 & 255:02x}:{index >> 8 & 255:02x}:{index & 255:02x}",
                              "Net", channel=str(index % 11 + 1)), index + 1)
        counters = rules.snapshot()["counters"]
        self.assertEqual(counters["bssids_dropped"], 8)
        self.assertLessEqual(len(rules._bssids), MAX_BSSIDS)

    def test_findings_cap_holds(self):
        rules = IdentityRules()
        for index in range(MAX_FINDINGS + 40):
            rules.feed(advert("20:be:b4:ba:b9:7f", f"Base{index}", channel=str(index % 11 + 1)), index * 2 + 1)
        self.assertLessEqual(len(rules._findings), MAX_FINDINGS)


if __name__ == "__main__":
    unittest.main()
