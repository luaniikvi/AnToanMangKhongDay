#!/usr/bin/env python3
"""One menu for the whole red-team kit: pick an attack, it fires and scores itself.

Live runs need root (raw socket). Capture does not; dumpcap carries its own
capabilities. Every attack is bounded to one IDS window and paced by attack.py.

    sudo python3 redteam/kit.py            # interactive menu
    python3 redteam/kit.py --list          # attacks and their rules
    sudo python3 redteam/kit.py --attack syn_flood --deliver shadow
    python3 redteam/kit.py --offline all   # pcaps only, no traffic
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

try:
    import attack as A
    import verify as V
except ImportError as exc:            # scapy missing is the common case
    raise SystemExit(f"missing dependency: {exc}. Install scapy: pip install scapy") from exc

ORDER = [name for name in A.ATTACKS if name != "arp_restore"]
RULE = {name: A.ATTACKS[name][2] for name in ORDER}
ROOT = os.geteuid() == 0


def prepare_dir(path: Path) -> None:
    """Create the capture folder as the invoking user, never as root-owned."""
    path.mkdir(parents=True, exist_ok=True)
    uid, gid = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if os.geteuid() == 0 and uid:
        try:
            os.chown(path, int(uid), int(gid) if gid else -1)
        except OSError:
            pass


def banner(target: A.Target, deliver: str) -> None:
    print("=" * 64)
    print("  WiFi Sentinel red team kit")
    print("=" * 64)
    print(f"  interface : {target.iface}")
    print(f"  local     : {target.local}   ({target.mac})")
    print(f"  gateway   : {target.gateway}")
    print(f"  resolver  : {target.resolver}")
    print(f"  delivery  : {deliver}" + ("  (nothing answers)" if deliver == "shadow" else "  (hits the network)"))
    print(f"  privileges: {'root' if ROOT else 'user — live transmit will fail, offline works'}")
    print("=" * 64)


def menu(deliver: str) -> str:
    print("\n  #   attack          expects")
    print("  " + "-" * 44)
    for index, name in enumerate(ORDER, 1):
        print(f"  {index:<3} {name:<15} {RULE[name]}")
    print("  " + "-" * 44)
    print("  a   run every attack")
    print("  o   write pcaps only, transmit nothing")
    print("  r   replay an existing pcap")
    print("  d   toggle delivery (shadow / real)")
    print("  q   quit")
    try:
        return input("\n  choose: ").strip().lower()
    except EOFError:
        return "q"


def fire(name: str, target: A.Target, deliver: str, score: bool) -> bool:
    """Transmit one attack, then score it against the project's own analyzer."""
    A.DELIVERY = deliver
    factory, default, expect = A.ATTACKS[name]
    items = factory(target) if default == 1 else factory(target, default)
    now = time.time()
    for delay, packet in items:
        packet.time = now + delay
    print(f"\n  [{name}] firing {len(items)} frames, expecting {expect or 'no rule'}")

    pcap = None
    if not score:
        A.run(items, target, None)
        if name == "arp_poison":
            time.sleep(3)
            print("  restoring the gateway's real MAC")
            A.run(A.arp_restore(target), target, None)
        return True

    prepare_dir(V.CAPTURES)
    pcap = V.CAPTURES / f"{name}.pcap"
    with V.LiveCapture(target.iface, pcap):
        A.run(items, target, None)
        if name == "arp_poison":
            time.sleep(3)
            print("  restoring the gateway's real MAC")
            A.run(A.arp_restore(target), target, None)

    result = V.analyze(pcap, {"window": 10, "cooldown": 30})
    observed = set(result["rules"])
    expected = {value for value in expect.split(",") if value}
    missing = expected - observed
    for event in result["events"][:5]:
        print(f"    {event['rule_id']:<7} [{event['severity']:<6}] {event['evidence']}")
    extra = observed - expected
    if extra:
        print(f"    other rules from ambient traffic: {sorted(extra)}")
    verdict = "PASS" if not missing else f"FAIL (missing {sorted(missing)})"
    print(f"  {verdict}   pcap={pcap}")
    return not missing


def replay() -> None:
    path = input("  pcap path: ").strip().strip("'\"")
    if not path:
        return
    pcap = Path(path).expanduser()
    if not pcap.is_file():
        print(f"  no such file: {pcap}")
        return
    result = V.analyze(pcap, {"window": 10, "cooldown": 30})
    print(f"  rules: {result['rules']}")
    for event in result["events"][:10]:
        print(f"    {event['rule_id']:<7} {event['evidence']}")


def interactive(target: A.Target, deliver: str) -> int:
    while True:
        choice = menu(deliver)
        if choice in ("q", "quit", "exit"):
            return 0
        if choice == "d":
            deliver = "real" if deliver == "shadow" else "shadow"
            print(f"  delivery -> {deliver}")
            continue
        if choice == "o":
            folder = V.CAPTURES
            prepare_dir(folder)
            A.DELIVERY = deliver
            for name in ORDER:
                factory, default, _ = A.ATTACKS[name]
                items = factory(target) if default == 1 else factory(target, default)
                now = time.time()
                for delay, packet in items:
                    packet.time = now + delay
                A.run(items, target, folder / f"{name}.pcap")
            print(f"  pcaps in {folder}")
            continue
        if choice == "r":
            replay()
            continue
        if choice == "a":
            names = ORDER
        elif choice.isdigit() and 1 <= int(choice) <= len(ORDER):
            names = [ORDER[int(choice) - 1]]
        else:
            print("  pick a number, a, o, r, d or q")
            continue
        if not ROOT:
            print("  live transmit needs root. Re-run with: sudo python3 redteam/kit.py")
            continue
        for name in names:
            try:
                fire(name, target, deliver, score=True)
            except KeyboardInterrupt:
                print("\n  interrupted; nothing else will fire")
                return 130
            if len(names) > 1:
                time.sleep(1.0)


def main(argv) -> int:
    parser = argparse.ArgumentParser(description="Menu-driven red team kit for the WiFi IDS rules.")
    parser.add_argument("--attack", choices=ORDER + ["all"])
    parser.add_argument("--offline", choices=ORDER + ["all"], help="write pcaps instead of transmitting")
    parser.add_argument("--deliver", choices=("shadow", "real"), default="shadow")
    parser.add_argument("--iface")
    parser.add_argument("--gateway")
    parser.add_argument("--local")
    parser.add_argument("--resolver")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args(argv)

    if args.list:
        for name in ORDER:
            print(f"{name:<14} {RULE[name]}")
        return 0

    A.DELIVERY = args.deliver
    target = A.Target(args.iface, args.gateway, args.local, args.resolver)

    if args.offline:
        prepare_dir(V.CAPTURES)
        names = ORDER if args.offline == "all" else [args.offline]
        for name in names:
            factory, default, _ = A.ATTACKS[name]
            items = factory(target) if default == 1 else factory(target, default)
            now = time.time()
            for delay, packet in items:
                packet.time = now + delay
            A.run(items, target, V.CAPTURES / f"{name}.pcap")
        return 0

    if args.attack:
        names = ORDER if args.attack == "all" else [args.attack]
        if not ROOT:
            print("live transmit needs root. Re-run with: sudo python3 redteam/kit.py")
            return 2
        banner(target, args.deliver)
        ok = all(fire(name, target, args.deliver, score=True) for name in names)
        return 0 if ok else 1

    banner(target, args.deliver)
    return interactive(target, args.deliver)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
