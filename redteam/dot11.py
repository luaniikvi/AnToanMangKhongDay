#!/usr/bin/env python3
"""Active 802.11 management-frame stimulus: one bounded burst per model class.

The 802.3 kit in attack.py targets NetworkAnalyzer's rule engine, which the
Wi-Fi mode never runs (multilayer.py skips analyzer.feed and calls only
stats.add). This kit targets the other detector: the AWID 2 LightGBM model
behind CaptureSession(mode="wireless") -> InferenceEngine -> threat_policy.
Every frame is a well-formed Radiotap + 802.11 management frame, so the
project's own extractor produces the 75 AWID features the model expects.

Two frame properties decide whether the model labels a burst `flooding`, both
measured against this model with the project's extractor:

  radiotap.datarate (feat_46)  must be 1 Mbps. At 2 Mbps and above the score
                               falls under threat_policy's 0.80 floor.
  wlan.frag (feat_80)          must be 0. The 802.11 sequence-control field is
                               a 12-bit sequence number followed by a 4-bit
                               fragment number, so it has to be written as
                               SC=i<<4; SC=i alone sets frag on most frames and
                               the model then answers `normal`.

Two stimuli do not produce an alert, on purpose:

  auth_request    authentication requests stay `normal` at every rate, so a
                  clean result proves the pipeline does not fire on everything.
  assoc_response  association responses score `flooding` at 0.765, under
                  threat_policy's 0.80 floor, so the label is right but no alert
                  is raised. A clean result here proves the score floor works.

    sudo ./dot11.py deauth              # 200 frames, class flooding
    sudo ./dot11.py all                 # every stimulus in order
    python3 ./dot11.py all --offline    # write pcaps, transmit nothing
"""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from scapy.all import (RadioTap, Dot11, Dot11AssoReq, Dot11AssoResp, Dot11Auth,
                       Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt,
                       Dot11ProbeResp, Dot11ReassoReq, wrpcap)

RATE = 1          # Mbps; the model predicts flooding only at the 1 Mbps CCK rate
RSSI = -60        # dBm
CHANNEL_FREQ = 2412
BSSID = "aa:bb:cc:dd:ee:ff"
STATION = "11:22:33:44:55:66"
RATES_IE = b"\x82\x84\x8b\x96"
INTERVAL = 0.01   # 100 frames/s; 200 frames stay inside one IDS window


def radiotap(index: int, rate: int = RATE, rssi: int = RSSI) -> RadioTap:
    """Full Radiotap header. Every present bit raises AWID feature coverage.

    A bare RadioTap() sets no present bits, so feat_14..feat_25 and
    feat_46..feat_60 all come out NaN and coverage lands under
    threat_policy's 20% floor even when the label is right.
    """
    return RadioTap(
        present="TSFT+Flags+Rate+Channel+dBm_AntSignal+Antenna",
        mac_timestamp=1000 + index,
        Rate=rate,
        ChannelFrequency=CHANNEL_FREQ,
        ChannelFlags=("CCK" if rate <= 11 else "OFDM"),
        dBm_AntSignal=rssi,
        Antenna=1,
    )


def header(index: int, subtype: int, *, dst: str, src: str = BSSID) -> Dot11:
    return Dot11(type=0, subtype=subtype, addr1=dst, addr2=src, addr3=src,
                 SC=(index << 4) & 0xFFF0)


def beacon(index: int, *, bssid: str = BSSID, ssid: str = "TESTLAB", privacy: bool = False):
    head = header(index, 8, dst="ff:ff:ff:ff:ff:ff", src=bssid)
    cap = "ESS+privacy" if privacy else "ESS"
    return radiotap(index) / head / Dot11Beacon(cap=cap) / \
        Dot11Elt(ID="SSID", info=ssid) / Dot11Elt(ID="Rates", info=RATES_IE) / \
        Dot11Elt(ID="DSset", info=bytes([6]))


def probe_response(index: int, *, bssid: str = BSSID, ssid: str = "TESTLAB"):
    head = header(index, 5, dst=STATION, src=bssid)
    return radiotap(index) / head / Dot11ProbeResp(cap="ESS") / \
        Dot11Elt(ID="SSID", info=ssid) / Dot11Elt(ID="Rates", info=RATES_IE)


def deauth(index: int, *, reason: int = 1, dst: str = STATION, src: str = BSSID):
    return radiotap(index) / header(index, 12, dst=dst, src=src) / Dot11Deauth(reason=reason)


def disassoc(index: int, *, reason: int = 1, dst: str = STATION, src: str = BSSID):
    return radiotap(index) / header(index, 10, dst=dst, src=src) / Dot11Disas(reason=reason)


def assoc_request(index: int, *, src: str = STATION, ssid: str = "TESTLAB"):
    head = header(index, 0, dst=BSSID, src=src)
    return radiotap(index) / head / Dot11AssoReq(cap="ESS") / \
        Dot11Elt(ID="SSID", info=ssid) / Dot11Elt(ID="Rates", info=RATES_IE)


def reassoc_request(index: int, *, src: str = STATION, ssid: str = "TESTLAB"):
    # Subtype 2 is the reassociation request; Dot11ReassoReq must not be sent as 3.
    head = header(index, 2, dst=BSSID, src=src)
    return radiotap(index) / head / Dot11ReassoReq(cap="ESS") / \
        Dot11Elt(ID="SSID", info=ssid) / Dot11Elt(ID="Rates", info=RATES_IE)


def auth_request(index: int, *, src: str = STATION):
    # Subtype 11. Kept as a negative control: the model scores every rate `normal`.
    return radiotap(index) / header(index, 11, dst=BSSID, src=src) / \
        Dot11Auth(algo=0, seqnum=1, status=0)


def assoc_response(index: int, *, dst: str = STATION):
    return radiotap(index) / header(index, 1, dst=dst) / \
        Dot11AssoResp(cap="ESS", status=0) / Dot11Elt(ID="Rates", info=RATES_IE)


def build_flat(name: str, count: int):
    makers = {
        "deauth": lambda i: deauth(i),
        "disassoc": lambda i: disassoc(i),
        "assoc": lambda i: assoc_request(i),
        "reassoc": lambda i: reassoc_request(i),
        "beacon": lambda i: beacon(i),
        "probe_response": lambda i: probe_response(i),
    }
    make = makers[name]
    return [(i * INTERVAL, make(i)) for i in range(count)]


def build_broadcast_deauth(count: int):
    """Deauth addressed to every station: wider blast radius, same subtype."""
    return [(i * INTERVAL, deauth(i, dst="ff:ff:ff:ff:ff:ff")) for i in range(count)]


def build_beacon_spoof(count: int):
    """Rotating BSSIDs under one SSID: what a rogue/evil-twin sweep looks like."""
    return [(i * INTERVAL, beacon(i, bssid=f"02:aa:{i >> 16 & 255:02x}:{i >> 8 & 255:02x}:{i & 255:02x}:01"))
            for i in range(count)]


def build_assoc_rotating(count: int):
    """Association requests from rotating stations: many stations joining at once."""
    return [(i * INTERVAL, assoc_request(i, src=f"02:00:{i >> 16 & 255:02x}:{i >> 8 & 255:02x}:{i & 255:02x}:01"))
            for i in range(count)]


def build_auth_requests(count: int):
    """Authentication requests from rotating stations. Negative control."""
    return [(i * INTERVAL, auth_request(i, src=f"02:00:{i >> 16 & 255:02x}:{i >> 8 & 255:02x}:{i & 255:02x}:02"))
            for i in range(count)]


def build_assoc_responses(count: int):
    """Association responses from the AP: labelled flooding, but under the score floor."""
    return [(i * INTERVAL, assoc_response(i)) for i in range(count)]


ATTACKS = {
    "assoc":            (build_flat,              200, "flooding"),
    "reassoc":          (build_flat,              200, "flooding"),
    "beacon":           (build_flat,              200, "flooding"),
    "probe_response":   (build_flat,              200, "flooding"),
    "deauth":           (build_flat,              200, "flooding"),
    "disassoc":         (build_flat,              200, "flooding"),
    "broadcast_deauth": (build_broadcast_deauth,  200, "flooding"),
    "beacon_spoof":     (build_beacon_spoof,      200, "flooding"),
    "assoc_rotating":   (build_assoc_rotating,    200, "flooding"),
    "auth_request":     (build_auth_requests,     200, "normal"),
    "assoc_response":   (build_assoc_responses,   200, "flooding under score floor"),
}


def monitor_capable(iface: str) -> bool:
    """ARPHRD_IEEE80211 is 801 and radiotap is 803; a wired NIC reports 1.

    Injecting Radiotap frames through an Ethernet device does not produce
    802.11 on the wire, so transmit refuses instead of silently testing nothing.
    """
    try:
        kind = int(Path(f"/sys/class/net/{iface}/type").read_text())
    except (OSError, ValueError):
        return False
    return kind in (801, 803)


def run(items, iface: str, offline: Path | None):
    if offline is not None:
        base = time.time()
        for delay, packet in items:
            packet.time = base + delay
        wrpcap(str(offline), [p for _, p in items])
        print(f"wrote {len(items)} frames -> {offline}")
        return
    if not monitor_capable(iface):
        raise SystemExit(
            f"{iface} is not an 802.11 interface; transmitting Radiotap frames "
            f"through it would put garbage on the wire. Use --offline to write a pcap, "
            f"or bind a card in monitor mode with --iface."
        )
    from scapy.all import sendp
    now = time.time()
    for delay, packet in items:
        packet.time = now + delay
    sendp([p for _, p in items], iface=iface, verbose=0)
    print(f"sent {len(items)} frames on {iface}")


def main(argv) -> int:
    parser = argparse.ArgumentParser(description="Bounded 802.11 stimulus for the AWID 2 Wi-Fi detector.")
    parser.add_argument("attack", choices=sorted(ATTACKS) + ["all"])
    parser.add_argument("--count", type=int)
    parser.add_argument("--iface", default="eth0")
    parser.add_argument("--offline", type=Path, help="write a pcap instead of transmitting")
    args = parser.parse_args(argv)

    names = sorted(ATTACKS) if args.attack == "all" else [args.attack]
    for name in names:
        factory, default, expect = ATTACKS[name]
        count = args.count if args.count is not None else default
        items = factory(name, count) if factory is build_flat else factory(count)
        path = None
        if args.offline is not None:
            path = args.offline if len(names) == 1 else args.offline.with_name(
                f"{args.offline.stem}-{name}{args.offline.suffix}")
        print(f"[{name}] {len(items)} frames, expect {expect}")
        run(items, args.iface, path)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
