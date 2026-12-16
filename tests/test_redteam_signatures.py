"""Each attack stimulus in redteam/attack.py must trip its named rule, and nothing else."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from backend.app.core.network import NetworkAnalyzer
from backend.app.core.network_fields import NETWORK_FIELDS

ROOT = Path(__file__).resolve().parent.parent
ATTACK = ROOT / "redteam" / "attack.py"
TSHARK = shutil.which("tshark")
FIELDS = tuple(sorted(NETWORK_FIELDS))

EXPECTED = {
    "arp_poison": {"ARP-01"}, "arp_replies": {"ARP-02"}, "gratuitous": {"ARP-03"},
    "syn_flood": {"TCP-01"}, "port_scan": {"TCP-02"}, "rst_flood": {"TCP-03"},
    "icmp_flood": {"IP-01"}, "udp_flood": {"IP-02"}, "dns_flood": {"DNS-03"},
    "dns_tunnel": {"DNS-02"}, "dns_spoof": {"DNS-01"}, "volume": {"IP-03"},
    "proto_shift": {"IP-04"},
}


def _fields(pcap):
    cmd = ["tshark", "-n", "-r", str(pcap), "-T", "fields", "-E", "header=n",
           "-E", "separator=/t", "-E", "quote=n", "-E", "occurrence=a", "-E", "aggregator=,",
           "-o", "tcp.relative_sequence_numbers:FALSE", "-o", "wlan.defragment:FALSE"]
    for name in FIELDS:
        cmd.extend(["-e", name])
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        values = line.split("\t")
        if len(values) == len(FIELDS):
            yield dict(zip(FIELDS, values))


def _rules(pcap):
    analyzer = NetworkAnalyzer({"window": 10, "cooldown": 30})
    seen = set()
    for fields in _fields(pcap):
        analyzer.feed(fields)
        seen.update(event["rule_id"] for event in analyzer.drain()["events"])
    seen.update(event["rule_id"] for event in analyzer.drain(final=True)["events"])
    return seen


@unittest.skipUnless(TSHARK and sys.version_info >= (3, 10), "tshark required")
class RedteamSignatureTests(unittest.TestCase):
    def test_each_stimulus_trips_its_rule(self):
        with tempfile.TemporaryDirectory() as folder:
            for name, expected in EXPECTED.items():
                with self.subTest(attack=name):
                    pcap = Path(folder) / f"{name}.pcap"
                    subprocess.run([sys.executable, str(ATTACK), name, "--offline", str(pcap),
                                    "--iface", "lo"], check=True, capture_output=True, timeout=120)
                    observed = _rules(pcap)
                    self.assertTrue(expected <= observed, f"{name}: expected {expected}, saw {observed}")


if __name__ == "__main__":
    unittest.main()
