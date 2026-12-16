"""Bidirectional conversations, scoped to the capture, interface and VLAN."""

from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from math import sqrt

from .packets import FLAGS, context
from .stats import ratio


@dataclass(slots=True)
class Moments:
    n: int = 0
    mean: float = 0.0
    m2: float = 0.0
    low: float | None = None
    high: float | None = None

    def add(self, x):
        self.n += 1
        delta = x - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (x - self.mean)
        self.low = min(self.low, x) if self.low is not None else x
        self.high = max(self.high, x) if self.high is not None else x

    def export(self, name):
        return {
            name + "_min": self.low, name + "_max": self.high,
            name + "_mean": self.mean if self.n else None,
            name + "_std": sqrt(max(0.0, self.m2) / self.n) if self.n else None,
        }


@dataclass(slots=True)
class Flow:
    origin: dict
    start: float
    end: float
    lengths: Moments = field(default_factory=Moments)
    intervals: Moments = field(default_factory=Moments)
    flags: Counter = field(default_factory=Counter)
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    idle: float = 0
    retransmissions: int = 0
    unordered: int = 0
    syn: bool = False
    synack: bool = False
    established: bool = False
    reset: bool = False
    fin_directions: int = 0
    syn_seq: int | None = None
    synack_seq: int | None = None

    def add(self, p, fwd):
        ts, length, flags = p["timestamp"], p["length"] or 0, p["flags"]
        if self.lengths.n:
            if ts >= self.end:
                gap = ts - self.end
                self.intervals.add(gap)
                if gap > 1:
                    self.idle += gap
            else:
                self.unordered += 1
                self.start = min(self.start, ts)
        self.end = max(self.end, ts)
        self.lengths.add(length)
        if fwd:
            self.fwd_packets += 1
            self.fwd_bytes += length
        else:
            self.bwd_packets += 1
            self.bwd_bytes += length
        self.flags.update(flags)
        self.retransmissions += "retransmission" in p["tcp_errors"]
        if p["transport"] != "TCP":
            return
        detail = p["details"]
        seq, ack = detail.get("tcp.seq"), detail.get("tcp.ack")
        if "RST" in flags:
            self.reset = True
            p["handshake"] = "reset"
        elif "SYN" in flags:
            if fwd and "ACK" not in flags and not self.syn:
                self.syn, self.syn_seq = True, seq
                p["handshake"] = "syn"
            elif not fwd and "ACK" in flags and self.syn and not self.synack:
                if self.syn_seq is None or ack is None or ack == (self.syn_seq + 1) % (2**32):
                    self.synack, self.synack_seq = True, seq
                    p["handshake"] = "synack"
        elif fwd and self.synack and "ACK" in flags and not self.established:
            if self.synack_seq is None or ack is None or ack == (self.synack_seq + 1) % (2**32):
                self.established = True
                p["handshake"] = "complete"
        if "FIN" in flags:
            self.fin_directions |= 1 if fwd else 2

    def export(self, reason):
        duration = self.end - self.start
        packets = self.fwd_packets + self.bwd_packets
        size = self.fwd_bytes + self.bwd_bytes
        state = "bidirectional" if self.bwd_packets else "one_way"
        if self.origin["protocol"] == "TCP":
            if self.reset:
                state = "reset"
            elif self.fin_directions:
                state = "closed" if self.fin_directions == 3 else "half_closed"
            elif self.established:
                state = "established"
            else:
                state = "handshake_incomplete" if self.syn else "unknown"
        return {
            **self.origin, "start": self.start, "end": self.end, "duration": duration,
            "packets": packets, "bytes": size, "state": state, "end_reason": reason,
            "fwd_packets": self.fwd_packets, "bwd_packets": self.bwd_packets,
            "fwd_bytes": self.fwd_bytes, "bwd_bytes": self.bwd_bytes,
            "packets_per_second": ratio(packets, duration), "bytes_per_second": ratio(size, duration),
            **self.lengths.export("length"), **self.intervals.export("iat"),
            "flags": {name: self.flags[name] for name in FLAGS},
            "syn_ack_ratio": ratio(self.flags["SYN"], self.flags["ACK"]),
            "retransmissions": self.retransmissions, "out_of_order_timestamps": self.unordered,
            "active_time": max(0, duration - self.idle), "idle_time": self.idle,
            "upload_download_ratio": ratio(self.fwd_bytes, self.bwd_bytes),
            "handshake_completed": True if self.established else (
                False if self.syn and self.reset else None
            ),
        }


class FlowTable:
    def __init__(self, config):
        self.limit = config.get("max_flows", 8192)
        self.timeout = config.get("flow_timeout", 120)
        self.active = OrderedDict()
        self.total = self.evicted = 0
        self.done = []
        self.watermark = float("-inf")

    def _finish(self, key, reason):
        _, flow = self.active.pop(key)
        self.done.append(flow.export(reason))
        if reason == "capacity":
            self.evicted += 1

    def add(self, packet):
        ts, kind = packet["timestamp"], packet["transport"]
        if ts is None:
            return
        # Recency is monotone even when timestamps from multiple interfaces drift.
        self.watermark = max(ts, self.watermark)
        while self.active:
            oldest = next(iter(self.active))
            if self.watermark - self.active[oldest][0] < self.timeout:
                break
            self._finish(oldest, "timeout")
        if kind not in ("TCP", "UDP", "ICMP", "ICMPv6") or not packet["ip_version"]:
            return
        src = (packet["src_ip"], packet["src_port"])
        dst = (packet["dst_ip"], packet["dst_port"])
        if not src[0] or not dst[0] or (kind in ("TCP", "UDP") and (None in src or None in dst)):
            return
        key = (packet["interface"], packet["vlan"], kind, min(src, dst), max(src, dst))
        if key in self.active:
            _, old = self.active[key]
            if "SYN" in packet["flags"] and "ACK" not in packet["flags"] and (
                old.established or old.reset or old.fin_directions or not old.syn
                or ("tcp.seq" in packet["details"] and old.syn_seq != packet["details"]["tcp.seq"])
            ):
                self._finish(key, "tuple_reused")
        if key not in self.active:
            if len(self.active) >= self.limit:
                self._finish(next(iter(self.active)), "capacity")
            self.total += 1
            flow = Flow(dict(context(packet), protocol=kind, flow_id=f"F{self.total}"), ts, ts)
        else:
            _, flow = self.active.pop(key)
        self.active[key] = (self.watermark, flow)
        packet["flow_id"] = flow.origin["flow_id"]
        fwd = src == (flow.origin["src_ip"], flow.origin["src_port"])
        packet["flow_direction"] = "forward" if fwd else "backward"
        flow.add(packet, fwd)
        if flow.reset:
            self._finish(key, "reset")

    def drain(self, final):
        if final:
            while self.active:
                self._finish(next(iter(self.active)), "session_end")
        result, self.done = self.done, []
        return result
