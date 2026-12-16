#!/usr/bin/env python3
"""Capture a live attack run and score it with the project's own NetworkAnalyzer.

Process: dumpcap records the interface in the background, attack.py transmits,
dumpcap stops. The pcap is then fed through backend.app.core.network exactly as
the API feeds a live stream, and observed rule ids are diffed against expected.

    sudo ./verify.py all
    sudo ./verify.py syn_flood --deliver real
    ./verify.py --replay captures/x.pcap --expect ARP-01
"""
from __future__ import annotations

import argparse
import json
import os
import pwd
import shutil
import subprocess
import tempfile
import sys
import time
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app.core.network import NetworkAnalyzer          # noqa: E402
from backend.app.core.network_fields import NETWORK_FIELDS    # noqa: E402

CAPTURES = ROOT / "redteam" / "captures"
ATTACK = ROOT / "redteam" / "attack.py"
FIELDS = tuple(sorted(NETWORK_FIELDS))
EXPECTED = {
    "arp_poison": {"ARP-01", "ARP-03"}, "arp_replies": {"ARP-02"}, "gratuitous": {"ARP-03"},
    "syn_flood": {"TCP-01"}, "port_scan": {"TCP-02"}, "rst_flood": {"TCP-03"},
    "icmp_flood": {"IP-01"}, "udp_flood": {"IP-02"}, "dns_flood": {"DNS-03"},
    "dns_tunnel": {"DNS-02"}, "dns_spoof": {"DNS-01"}, "volume": {"IP-03"},
    "proto_shift": {"IP-04"},
}


def default_iface() -> str:
    """The interface carrying the default route — i.e. the connected network."""
    out = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True).stdout
    for line in out.splitlines():
        parts = line.split()
        if "dev" in parts:
            return parts[parts.index("dev") + 1]
    raise SystemExit("no default route; pass --iface explicitly")


def _invoking_user():
    """dumpcap drops to the user that started it, so restore the real user under sudo.

    Popen(user=, group=) swaps uid and gid but leaves root's supplementary group
    list in place, which removes wireshark and makes exec of the group-readable
    /usr/bin/dumpcap fail with EACCES. Carry the invoking user's groups over too.
    """
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() != 0 or not uid:
        return {}
    drop = {"user": int(uid)}
    if gid:
        drop["group"] = int(gid)
        try:
            name = pwd.getpwuid(int(uid)).pw_name
            drop["extra_groups"] = os.getgrouplist(name, int(gid))
        except KeyError:
            pass  # uid with no passwd entry: nothing to look groups up in
    return drop


def reclaim_dir(path: Path) -> None:
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid and path.exists():
        try:
            os.chown(path, int(uid), int(gid) if gid else -1)
        except OSError:
            pass


def reclaim(path: Path) -> None:
    """dumpcap writes as the wireshark user; hand the file back so later runs own it."""
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid and path.exists():
        try:
            os.chown(path, int(uid), int(gid) if gid else -1)
        except OSError:
            pass


class LiveCapture:
    """Stage the capture in /tmp, then move it into the project.

    dumpcap drops privileges away from root, so it cannot traverse a 0700 home
    directory and writing straight into the project fails with "Permission denied".
    /tmp is world-writable with the sticky bit, so staging there always works.
    """

    def __init__(self, iface: str, path: Path):
        self.iface, self.path = iface, path
        self.staged = Path(tempfile.gettempdir()) / f"rt-{os.getpid()}-{uuid4().hex[:10]}.pcap"
        self.proc = None

    def __enter__(self):
        cmd = ["dumpcap", "-i", self.iface, "-w", str(self.staged),
               "-q", "-F", "pcap", "-B", "8"]
        try:
            self.proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                         **_invoking_user())
        except OSError as exc:
            self.staged.unlink(missing_ok=True)
            raise SystemExit(
                f"cannot exec {cmd[0]}: {exc}\n"
                f"  check `getcap {cmd[0]}` and `id -nG $SUDO_USER`: "
                "dumpcap is group-readable and needs the wireshark group"
            ) from exc
        time.sleep(1.0)  # let dumpcap open the adapter before the burst
        if self.proc.poll() is not None:
            detail = self.proc.stderr.read().decode(errors="replace").strip()
            self.staged.unlink(missing_ok=True)
            raise SystemExit(f"dumpcap exited immediately:\n{detail}")
        return self

    def __exit__(self, *exc_info):
        time.sleep(1.0)  # flush the tail of the burst
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)
        if not self.staged.exists():
            if exc_info[0] is None:
                raise SystemExit(f"dumpcap produced no capture on {self.iface}; is the interface up?")
            return False  # let the real exception propagate
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        reclaim_dir(parent)
        self.path.unlink(missing_ok=True)
        shutil.move(str(self.staged), str(self.path))
        reclaim(self.path)
        return False


def iter_fields(pcap: Path):
    """Same dissection options as TShark.iter_fields, without the pandas import chain."""
    cmd = ["tshark", "-n", "-l", "-r", str(pcap), "-T", "fields",
           "-E", "header=n", "-E", "separator=/t", "-E", "quote=n",
           "-E", "occurrence=a", "-E", "aggregator=,",
           "-o", "tcp.relative_sequence_numbers:FALSE", "-o", "wlan.defragment:FALSE"]
    for name in FIELDS:
        cmd.extend(["-e", name])
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    for line in out.splitlines():
        values = line.split("\t")
        if len(values) == len(FIELDS):
            yield dict(zip(FIELDS, values))


def analyze(pcap: Path, config: dict) -> dict:
    analyzer = NetworkAnalyzer(config)
    seen = []
    for fields in iter_fields(pcap):
        analyzer.feed(fields)
        for event in analyzer.drain()["events"]:
            seen.append(event)
    for event in analyzer.drain(final=True)["events"]:
        seen.append(event)
    return {
        "rules": sorted({e["rule_id"] for e in seen}),
        "events": [{"rule_id": e["rule_id"], "evidence": e["evidence"], "severity": e["severity"]}
                   for e in seen],
        "summary": analyzer.summary(),
    }


def run_one(name: str, iface: str, deliver: str) -> dict:
    pcap = CAPTURES / f"{name}.pcap"
    CAPTURES.mkdir(exist_ok=True)
    with LiveCapture(iface, pcap):
        try:
            attack = subprocess.run(
                [sys.executable, str(ATTACK), name, "--iface", iface, "--deliver", deliver],
                capture_output=True, text=True, timeout=120,
            )
        except subprocess.TimeoutExpired:
            return {"attack": name, "error": "attack timed out after 120s", "pcap": str(pcap)}
    if attack.returncode != 0:
        return {"attack": name, "error": attack.stderr[-2000:], "pcap": str(pcap)}
    started = time.time()
    result = analyze(pcap, {"window": 10, "cooldown": 30})
    result.update(attack=name, pcap=str(pcap), analyze_seconds=round(time.time() - started, 1))
    return result


def main(argv) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("attack", nargs="?", default="all")
    parser.add_argument("--iface", help="defaults to the interface with the default route")
    parser.add_argument("--deliver", choices=("shadow", "real"), default="shadow")
    parser.add_argument("--replay", type=Path)
    parser.add_argument("--expect", default="")
    parser.add_argument("--report", type=Path, default=CAPTURES / "report.json")
    args = parser.parse_args(argv)

    if args.replay:
        result = analyze(args.replay, {"window": 10, "cooldown": 30})
        expect = {value for value in args.expect.split(",") if value}
        missing = expect - set(result["rules"])
        print(json.dumps(result, indent=2))
        print("PASS" if not missing else f"MISSING {sorted(missing)}")
        return 0 if not missing else 1

    args.iface = args.iface or default_iface()
    names = list(EXPECTED) if args.attack == "all" else [args.attack]
    report = {"iface": args.iface, "deliver": args.deliver, "results": []}
    for name in names:
        expected = EXPECTED.get(name, set())
        print(f"=== {name}: expecting {sorted(expected)}")
        result = run_one(name, args.iface, args.deliver)
        if "error" in result:
            print(f"  attack failed: {result['error']}")
            report["results"].append(result)
            continue
        observed = set(result["rules"])
        missing = expected - observed
        result.update(expected=sorted(expected), observed=result["rules"],
                      verdict="PASS" if not missing else "FAIL", missing=sorted(missing))
        for event in result["events"][:4]:
            print(f"  {event['rule_id']} [{event['severity']}] {json.dumps(event['evidence'], ensure_ascii=False)}")
        print(f"  {result['verdict']}  observed={result['rules']}")
        result.pop("events")
        report["results"].append(result)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False))

    passed = sum(r.get("verdict") == "PASS" for r in report["results"])
    print(f"\n{passed}/{len(report['results'])} passed -> {args.report}")
    return 0 if passed == len(report["results"]) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
