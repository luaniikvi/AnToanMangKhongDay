"""Per-capture state shared by offline, Replay and Live. No raw packets are retained."""
from collections import Counter
from dataclasses import dataclass, field

from .analysis_errors import AnalysisError
from .network import NetworkAnalyzer
from .network.packets import context, normalize
from .network_ai import get_network_model
from .wifi_audit import WirelessAudit
from .wireless import unicast


@dataclass
class Profile:
    """Observed sender only. Compare the latest bucket to prior complete buckets."""
    identity: dict
    first: float | None
    last: float | None = None
    packets: int = 0
    size: int = 0
    queries: int = 0
    peers: set = field(default_factory=set)
    protocols: Counter = field(default_factory=Counter)
    bucket: int | None = None
    period_bytes: int = 0
    baseline: float | None = None
    periods: int = 0
    limited: bool = False

    def add(self, p):
        ts, length = p["timestamp"], p["length"] or 0
        self.packets += 1
        self.size += length
        peer = p["dst_ip"] or p["dst_mac"]
        if peer and len(self.peers) < 128:
            self.peers.add(peer)
        elif peer and peer not in self.peers:
            self.limited = True
        self.queries += p["protocol"] == "DNS" and p["details"].get("response") is False
        proto = p["protocol"]
        self.protocols[proto if proto in self.protocols or len(self.protocols) < 32 else "Other"] += 1
        if ts is None:
            return
        self.first = ts if self.first is None else min(ts, self.first)
        self.last = ts if self.last is None else max(ts, self.last)
        if self.bucket is None:
            self.bucket = ts
        if ts >= self.bucket + 10:
            rate = self.period_bytes * 8 / 10
            self.baseline = rate if self.baseline is None else .8 * self.baseline + .2 * rate
            self.periods += 1
            self.bucket += 10 * int((ts - self.bucket) // 10)
            self.period_bytes = 0
        if ts >= self.bucket:
            self.period_bytes += length

    def export(self):
        elapsed = self.last - self.bucket if self.last is not None else 0
        return dict(self.identity, packets=self.packets, bytes=self.size, first_seen=self.first,
                    last_seen=self.last, queries=self.queries, protocols=dict(self.protocols),
                    peers=len(self.peers), peers_limited=self.limited, baseline_bps=self.baseline,
                    baseline_periods=self.periods, latest_bps=self.period_bytes*8/elapsed if elapsed else None)


class Topology:
    def __init__(self):
        self.devices, self.links = {}, {}
        self.limited = False

    def add(self, p):
        scope = p["interface"], p["vlan"]
        src, dst = p["src_ip"], p["dst_ip"]
        mac, target = p["src_mac"], p["dst_mac"]
        # Do not infer the MAC of a routed IP. An IP endpoint and L2 sender
        # may be different devices. Keep the two observed address pairs separate.
        device = src or (mac if unicast(mac) else None)
        if device:
            key = (*scope, device)
            if key not in self.devices and len(self.devices) < 2048:
                self.devices[key] = Profile(dict(device=device, src_ip=src, ip=src, mac=None if src else mac,
                    interface=scope[0], vlan=scope[1], basis="source_ip" if src else "source_mac"), p["timestamp"])
            if key in self.devices:
                self.devices[key].add(p)
            else:
                self.limited = True
        if not ((src and dst) or (mac and target)):
            return
        key = (*scope, src, dst, mac, target, p["protocol"])
        if key not in self.links and len(self.links) >= 4096:
            self.limited = True
            return
        item = self.links.setdefault(key, dict(src_ip=src, dst_ip=dst, src_mac=mac, dst_mac=target,
            interface=scope[0], vlan=scope[1], protocol=p["protocol"], packets=0, bytes=0, basis="observed"))
        item["packets"] += 1
        item["bytes"] += p["length"] or 0


def wireless_eligibility(fields, mode):
    """Read-only check shared by the offline preview and the original packet path."""
    raw = fields.get("frame.encap_type") in {"20", "23"}
    wifi = raw and fields.get("wlan.fc.type") in {"0", "1", "2"}
    if raw and mode != "network":
        if not wifi or fields.get("_ws.malformed"):
            raise AnalysisError("not_80211", f"Khung {fields['frame.number']} không đủ điều kiện AWID 2.")
        if fields.get("frame.cap_len") != fields.get("frame.len"):
            raise AnalysisError("truncated_frames", "Không phân loại AWID trên khung bị cắt.")
    return raw, wifi


class CaptureSession:
    def __init__(self, *, config=None, mode="auto", sink=None, session_key=None):
        self.mode, self.sink, self.key = mode, sink, session_key
        self.analyzer = NetworkAnalyzer(config)
        self.audit = WirelessAudit(session_key.scope if session_key else None)
        self.topology = Topology()
        self.packets = []
        self.network = self.wireless = self.predictions = self.ai_alerts = 0
        self.model = get_network_model()

    def feed(self, fields, decoded=None):
        raw, wifi = wireless_eligibility(fields, self.mode)
        if wifi and self.mode != "network":
            self.wireless += 1
        unlocked = self.audit.feed(fields, decoded)
        if self.mode == "wireless":
            if not wifi:
                raise AnalysisError("not_80211", "Chế độ Wi-Fi chỉ nhận khung 802.11. Hãy chọn Tự động.")
            radio = {k: v for k, v in fields.items() if k.startswith(("frame.", "wlan.", "wlan_radio.", "radiotap."))}
            radio["frame.protocols"] = ":".join(s for s in fields.get("frame.protocols", "").split(":")
                                                if s in {"radiotap", "wlan_radio", "wlan"})
            p = normalize(radio)
            self.analyzer.stats.add(p, False)
        else:
            observed = decoded if unlocked else fields
            p = self.analyzer.feed(observed)
            if unlocked:
                p["visibility"] = "decrypted_wifi"
            if p["ip_version"] or p["protocol"] == "ARP" or (not raw and "Ethernet" in p["stack"]):
                self.network += 1
            self.topology.add(p)
        self.packets.append(p)
        return wifi and self.mode != "network"

    def flush(self, final=False):
        rows = self.analyzer.drain(final)
        rows["packets"], self.packets = self.packets, []
        if final:
            rows["devices"] = [p.export() for p in self.topology.devices.values()]
            rows["links"] = list(self.topology.links.values())
        if self.sink:
            self.sink({k:v for k,v in rows.items() if k not in {"flows", "events"}})
        for i in range(0, len(rows["flows"]), 256):
            batch = rows["flows"][i:i+256]
            by_id = {f["flow_id"]:f for f in batch}
            predictions = self.model.predict(batch) if self.mode != "wireless" else []
            self.predictions += len(predictions)
            for pred in predictions:
                flow = by_id[pred["flow_id"]]
                pred.update(context(flow))
                pred["timestamp"] = flow["end"]
                if pred["is_anomaly"]:
                    self.ai_alerts += 1
                    rows["events"].append(dict(context(pred), source="network_ai", category="TCP/IP",
                        title=f"Dự đoán luồng · {pred['label']}", severity="medium",
                        evidence=pred, condition="Lớp có điểm cao nhất khác lớp bình thường của mô hình.",
                        false_positives="Khác môi trường huấn luyện hoặc thiếu một chiều luồng.",
                        recommendation="Đối chiếu đóng góp TreeSHAP và nhật ký ở hai đầu kết nối."))
            if self.sink:
                self.sink({"flows": batch, "predictions": predictions})
        if self.sink:
            self.sink({"events": rows["events"]})

    def snapshot(self):
        mode = ("hybrid" if self.wireless else "network") if self.network else (
            "wireless" if self.wireless else "insufficient")
        net = self.analyzer.summary()
        ai = self.model.status()
        net.update(wireless=self.audit.summary(), devices=len(self.topology.devices),
                   links=len(self.topology.links), topology_limited=self.topology.limited,
                   ai={k:ai.get(k) for k in ("status","ready","message","version","schema_checksum","dataset","algorithm","model_checksum")},
                   predictions=self.predictions, network_packets=self.network)
        if self.ai_alerts:
            net["alerts"]["TCP/IP"] = net["alerts"].get("TCP/IP", 0) + self.ai_alerts
        return dict(network=net, analysis_mode=mode, wireless_samples=self.wireless,
                    samples=net["packets"])
