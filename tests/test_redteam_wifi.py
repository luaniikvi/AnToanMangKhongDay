"""The 802.11 kit must reach the AWID model path and honour the score floor."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from backend.app.core import threat_policy

ROOT = Path(__file__).resolve().parent.parent
DOT11 = ROOT / "redteam" / "dot11.py"
VERIFY = ROOT / "redteam" / "verify_wifi.py"
TSHARK = shutil.which("tshark")

EXPECTED = {
    "assoc": "flooding", "reassoc": "flooding", "beacon": "flooding",
    "probe_response": "flooding", "deauth": "flooding", "disassoc": "flooding",
    "broadcast_deauth": "flooding", "beacon_spoof": "flooding",
    "assoc_rotating": "flooding", "auth_request": "normal",
    "assoc_response": "below_floor",
}


@unittest.skipUnless(TSHARK, "tshark required")
class WifiStimulusTests(unittest.TestCase):
    def test_every_stimulus_matches_its_expected_model_response(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder) / "x.pcap"
            subprocess.run([sys.executable, str(DOT11), "all", "--offline", str(out)],
                           check=True, capture_output=True, timeout=180)
            report = Path(folder) / "report.json"
            run = subprocess.run([sys.executable, str(VERIFY), folder, "--report", str(report)],
                                 capture_output=True, text=True, timeout=300)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            import json
            data = json.loads(report.read_text())
            self.assertEqual(data["passed"], data["total"], run.stdout)
            self.assertEqual({item["attack"] for item in data["results"]}, set(EXPECTED))

    def test_negative_control_stays_normal(self):
        with tempfile.TemporaryDirectory() as folder:
            pcap = Path(folder) / "auth_request.pcap"
            subprocess.run([sys.executable, str(DOT11), "auth_request", "--offline", str(pcap)],
                           check=True, capture_output=True, timeout=120)
            run = subprocess.run([sys.executable, str(VERIFY), str(pcap)],
                                 capture_output=True, text=True, timeout=180)
            self.assertIn("PASS", run.stdout, run.stdout + run.stderr)

    def test_assoc_response_is_labelled_but_blocked_by_the_score_floor(self):
        with tempfile.TemporaryDirectory() as folder:
            pcap = Path(folder) / "assoc_response.pcap"
            subprocess.run([sys.executable, str(DOT11), "assoc_response", "--offline", str(pcap)],
                           check=True, capture_output=True, timeout=120)
            run = subprocess.run([sys.executable, str(VERIFY), str(pcap)],
                                 capture_output=True, text=True, timeout=180)
            self.assertIn("no alert", run.stdout, run.stdout + run.stderr)
            self.assertIn("0.76", run.stdout)

    def test_wired_interface_refuses_to_transmit(self):
        run = subprocess.run([sys.executable, str(DOT11), "deauth", "--iface", "eth0"],
                             capture_output=True, text=True, timeout=60)
        self.assertNotEqual(run.returncode, 0)
        self.assertIn("not an 802.11 interface", run.stderr)


if __name__ == "__main__":
    unittest.main()
