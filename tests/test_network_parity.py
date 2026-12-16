"""Independent TShark display-filter and Conversations comparisons, offline stdin."""

import os
import re
import shutil
import subprocess
import unittest

from backend.app.core.network import NetworkAnalyzer
from backend.app.core.network_fields import NETWORK_FIELDS
from backend.app.core.wifi_audit import WirelessAudit
from tests.network_fixtures import ethernet, mixed, radiotap, wifi

TSHARK = os.environ.get("WIFI_SENTINEL_TSHARK") or shutil.which("tshark")
WIFI_FIELDS = """
wlan.fc.type wlan.fc.subtype wlan.fc.protected wlan.sa wlan.da wlan.ta wlan.ra
wlan.bssid wlan.ssid wlan.fixed.capabilities.privacy wlan.rsn.version wlan.rsn.akms.type
wlan.rsn.pcs.type wlan.rsn.gcs.type wlan.rsn.akms.oui wlan.rsn.pcs.oui wlan.rsn.gcs.oui
wlan.rsn.capabilities.mfpc wlan.rsn.capabilities.mfpr wlan.wfa.ie.wpa.version
wlan.wfa.ie.wpa.mcs.type wlan.wfa.ie.wpa.ucs.type wlan.wfa.ie.wpa.akms.type wlan.wep.iv
radiotap.dbm_antsignal
""".split()


def tshark(content, *args):
    return subprocess.check_output(
        [TSHARK, "-n", "-r", "-", "-o", "wlan.enable_decryption:FALSE", *args],
        input=content, timeout=30,
    ).decode("utf-8")


def fields(content, names, expression=None):
    args = ["-T", "fields", "-E", "occurrence=a", "-E", "aggregator=,"]
    if expression:
        args.extend(["-Y", expression])
    for name in names:
        args.extend(("-e", name))
    result = tshark(content, *args)
    return [dict(zip(names, line.split("\t"), strict=True)) for line in result.splitlines()]


@unittest.skipUnless(TSHARK, "TShark is not installed")
class TSharkParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        names = set(NETWORK_FIELDS).union(WIFI_FIELDS)
        supported = set()
        with subprocess.Popen([TSHARK, "-G", "fields"], stdout=subprocess.PIPE) as process:
            for line in process.stdout:
                cols = line.split(b"\t", 3)
                if len(cols) >= 3 and cols[2].decode("utf-8", "ignore") in names:
                    supported.add(cols[2].decode("utf-8"))
            if process.wait(timeout=30):
                raise RuntimeError("TShark field probe failed")
        cls.names = sorted(supported) + ["_ws.malformed"]
        cls.content = ethernet()
        cls.rows = fields(cls.content, cls.names)
        cls.analyzer = NetworkAnalyzer()
        cls.packets = [cls.analyzer.feed(row) for row in cls.rows]
        cls.records = cls.analyzer.drain(final=True)
        cls.summary = cls.analyzer.summary()

    def test_identifiers_lengths_rates_and_ports(self):
        independent = fields(self.content, [
            "frame.number", "frame.time_epoch", "frame.len", "frame.cap_len", "ip.src", "ip.dst",
            "ipv6.src", "ipv6.dst", "udp.srcport", "udp.dstport", "tcp.srcport", "tcp.dstport",
            "tcp.flags.syn", "tcp.flags.ack", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
        ])
        self.assertEqual(len(independent), self.summary["packets"])
        self.assertEqual(self.summary["packets"], 7)
        size = sum(int(row["frame.len"]) for row in independent)
        self.assertEqual(size, self.summary["bytes"])
        self.assertEqual(size, 464)
        self.assertAlmostEqual(self.summary["packets_per_second"], 7 / .6, places=4)
        self.assertAlmostEqual(self.summary["bits_per_second"], size * 8 / .6, places=2)
        for expected, actual in zip(independent, self.packets, strict=True):
            self.assertFalse(actual["malformed"])
            self.assertEqual(expected["frame.time_epoch"], actual["time_epoch"])
            self.assertEqual(int(expected["frame.number"]), actual["number"])
            self.assertEqual(int(expected["frame.len"]), actual["length"])
            self.assertEqual(int(expected["frame.cap_len"]), actual["capture_length"])
            for side in ("src", "dst"):
                ip = expected["ip." + side] or expected["ipv6." + side] or expected["arp." + side + ".proto_ipv4"]
                port = expected["tcp." + side + "port"] or expected["udp." + side + "port"]
                self.assertEqual(ip, actual[side + "_ip"])
                self.assertEqual(int(port) if port else None, actual[side + "_port"])
            for flag in ("syn", "ack"):
                self.assertEqual(expected["tcp.flags." + flag] in ("True", "1"), flag.upper() in actual["flags"])

    def test_protocol_distribution(self):
        expected = {"TCP": 3, "UDP": 1, "DNS": 2, "ARP": 1}
        self.assertEqual(self.summary["protocols"], expected)
        filters = {"TCP": "tcp", "UDP": "udp", "IPv4": "ip", "IPv6": "ipv6", "DNS": "dns", "ARP": "arp"}
        for layer, expression in filters.items():
            matches = fields(self.content, ["frame.number"], expression)
            self.assertEqual(len(matches), self.summary["layers"][layer], layer)

    def test_dns_arp(self):
        q, = fields(self.content, ["dns.qry.name", "dns.id", "dns.qry.type"], "dns.flags.response == 0")
        r, = fields(self.content, ["dns.a", "dns.resp.ttl", "dns.flags.rcode"], "dns.flags.response == 1")
        query, response = self.records["dns"]
        self.assertEqual(query["domain"], q["dns.qry.name"])
        self.assertEqual(query["transaction_id"], int(q["dns.id"], 0))
        self.assertEqual(response["query_frame"], query["number"])
        self.assertAlmostEqual(response["response_ms"], 100, places=3)
        self.assertEqual(response["answers"], [r["dns.a"]])
        self.assertEqual(response["ttls"], [int(r["dns.resp.ttl"])])
        mapping, = fields(self.content, ["arp.src.proto_ipv4", "arp.src.hw_mac"], "arp")
        observed, = self.records["arp"]
        self.assertEqual(mapping["arp.src.proto_ipv4"], observed["src_ip"])
        self.assertEqual(mapping["arp.src.hw_mac"], observed["sender_mac"])

    def test_conversations(self):
        for token in ("tcp", "udp"):
            output = tshark(self.content, "-q", "-z", "conv," + token)
            lines = [line for line in output.splitlines() if "<->" in line]
            flows = [flow for flow in self.records["flows"] if flow["protocol"] == token.upper()]
            self.assertEqual(len(lines), len(flows))
            for flow in flows:
                row, = [row for row in lines if flow["src_ip"] in row and flow["dst_ip"] in row]
                counts = re.findall(r"(\d+)\s+(\d+)\s+bytes?", row)
                self.assertEqual([tuple(map(int, pair)) for pair in counts], [
                    (flow["bwd_packets"], flow["bwd_bytes"]),
                    (flow["fwd_packets"], flow["fwd_bytes"]),
                    (flow["packets"], flow["bytes"]),
                ])

    def test_wifi_radiotap_and_multiple_interfaces(self):
        for fixture, encap in ((wifi, "20"), (radiotap, "23"), (mixed, "20")):
            rows = fields(fixture(), self.names)
            beacon = rows[-1]
            self.assertFalse(beacon["_ws.malformed"])
            self.assertEqual(beacon["frame.encap_type"], encap)
            audit = WirelessAudit()
            for row in rows:
                audit.feed(row)
            profile, = audit.summary()["networks"]
            self.assertEqual(profile["ssid"], "Sentinel-Test")
            self.assertEqual(profile["security"], "WPA2")
            self.assertEqual(profile["pmf"], "optional")
            self.assertEqual(profile["ciphers"], ["CCMP-128"])
            if fixture == mixed:
                self.assertEqual(len(rows), 8)
                self.assertEqual({row["frame.interface_id"] for row in rows}, {"0", "1"})
            if fixture == radiotap:
                self.assertEqual(beacon["radiotap.dbm_antsignal"], "-55")


if __name__ == "__main__":
    unittest.main()
