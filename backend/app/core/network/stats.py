"""Session counters with bounded cardinality and coarsening event-time bins."""

from collections import Counter
from ipaddress import ip_address, ip_network
from math import floor


class Ranked:
    """Exact up to the cap. Keep counting admitted keys and disclose overflow."""

    def __init__(self, limit=16384):
        self.values = Counter()
        self.limit = limit
        self.overflow = False

    def add(self, key, value=1):
        if key is None:
            return
        if len(self.values) >= self.limit and key not in self.values:
            self.overflow = True
            return
        self.values[key] += value

    def top(self):
        return dict(self.values.most_common(10))


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


class Timeline:
    def __init__(self):
        self.width = 1
        self.bins = {}

    def add(self, ts, length, query):
        if ts is None:
            return
        key = floor(ts / self.width) * self.width
        bucket = self.bins.setdefault(key, [0, 0, 0])
        bucket[0] += 1
        bucket[1] += length
        bucket[2] += int(query)
        while len(self.bins) > 120:
            self.width *= 2
            reduced = {}
            for start, values in self.bins.items():
                key = start // self.width * self.width
                merged = reduced.setdefault(key, [0, 0, 0])
                for index, value in enumerate(values):
                    merged[index] += value
            self.bins = reduced

    def rows(self):
        return [dict(timestamp=k, packets=p, bytes=b, queries=q)
                for k, (p, b, q) in sorted(self.bins.items())]


class Statistics:
    def __init__(self, config):
        self.networks = [ip_network(s, strict=False) for s in config.get("local_networks", [])]
        self.packets = self.bytes = self.untimed = self.malformed = 0
        self.start = self.end = None
        self.sources, self.destinations, self.ports, self.devices = (Ranked() for _ in range(4))
        self.protocols, self.layers = Ranked(128), Ranked(128)
        self.layer_bytes, self.tcp_errors = Ranked(128), Counter()
        self.directions, self.direction_bytes = Counter(), Counter()
        self.timeline = Timeline()

    def direction(self, packet):
        if not self.networks or not packet["ip_version"]:
            return "unknown"
        try:
            src, dst = ip_address(packet["src_ip"]), ip_address(packet["dst_ip"])
        except ValueError:
            return "unknown"
        a = any(src in net for net in self.networks)
        b = any(dst in net for net in self.networks)
        return ("internal" if b else "outbound") if a else ("inbound" if b else "external")

    def add(self, packet, query):
        ts, length = packet["timestamp"], packet["length"] or 0
        self.packets += 1
        self.bytes += length
        self.malformed += packet["malformed"]
        if ts is not None:
            self.start = ts if self.start is None else min(self.start, ts)
            self.end = ts if self.end is None else max(self.end, ts)
        else:
            self.untimed += 1
        self.timeline.add(ts, length, query)
        self.protocols.add(packet["protocol"])
        for layer in set(packet["stack"]):
            self.layers.add(layer)
            self.layer_bytes.add(layer, length)
        if packet["ip_version"]:
            self.sources.add(packet["src_ip"], length)
            self.destinations.add(packet["dst_ip"], length)
        for mac in {packet["src_mac"], packet["dst_mac"]}:
            self.devices.add(mac, length)
        if packet["dst_port"] is not None:
            self.ports.add(f"{packet['transport']}/{packet['dst_port']}")
        self.tcp_errors.update(packet["tcp_errors"])
        direction = self.direction(packet)
        packet["direction"] = direction
        self.directions[direction] += 1
        self.direction_bytes[direction] += length

    def summary(self):
        duration = self.end - self.start if self.start is not None else None
        elapsed = None if self.untimed else duration
        primary = dict(self.protocols.values)
        if self.protocols.overflow:
            primary["Other"] = self.packets - sum(primary.values())
        return {
            "packets": self.packets, "bytes": self.bytes, "start": self.start, "end": self.end,
            "duration": duration, "untimed": self.untimed, "malformed": self.malformed,
            "packets_per_second": ratio(self.packets, elapsed),
            "bytes_per_second": ratio(self.bytes, elapsed),
            "bits_per_second": ratio(8 * self.bytes, elapsed),
            "average_length": ratio(self.bytes, self.packets),
            "source_ips": len(self.sources.values), "destination_ips": len(self.destinations.values),
            "macs": len(self.devices.values), "top_devices": self.devices.top(),
            "top_sources": self.sources.top(), "top_destinations": self.destinations.top(),
            "top_ports": self.ports.top(), "protocols": primary, "layers": dict(self.layers.values),
            "layer_bytes": dict(self.layer_bytes.values), "directions": dict(self.directions),
            "direction_bytes": dict(self.direction_bytes), "tcp_errors": dict(self.tcp_errors),
            "timeline": self.timeline.rows(), "bin_seconds": self.timeline.width,
            "cardinality_limited": any(c.overflow for c in (
                self.sources, self.destinations, self.devices, self.ports, self.protocols, self.layers,
            )),
        }
