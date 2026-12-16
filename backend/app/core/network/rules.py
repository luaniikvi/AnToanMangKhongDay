"""Session-local, passive detectors. Events describe evidence, not attribution."""

from collections import Counter, OrderedDict, deque
from math import log2

from .packets import context, first, integer, yes

THRESHOLDS = {
    "arp_changes": 2, "arp_replies": 30, "gratuitous_arp": 15, "syn": 100,
    "dns_unmatched": 8, "dns_tunnel": 25, "ports": 30, "icmp": 300,
    "udp": 1000, "dns_flood": 200, "rst": 50, "volume_bytes": 10_000_000,
}

ARP_NOTE = "DHCP cấp lại địa chỉ, proxy ARP, đổi thiết bị hoặc chuyển đổi dự phòng."
ARP_ACTION = "Đối chiếu bảng DHCP, cấu hình gateway và MAC trên switch trước khi xử lý."
DNS_NOTE = "Bản ghi thiếu một chiều, cache, CDN, chia tải, chuyển mạng hoặc DNS nội bộ."
DNS_ACTION = "Đối chiếu nhật ký trình phân giải, cấu hình DNS và dữ liệu xác thực DNSSEC nếu có."
TCP_NOTE = "Lưu lượng tăng hợp lệ, mất gói, điểm thu chỉ thấy một chiều hoặc dịch vụ quá tải."
TCP_ACTION = "Kiểm tra số liệu tại máy chủ và đối chiếu hai chiều ở điểm thu được phép."

# title, category, severity, predicate, alternatives, next step
RULES = {
    "ARP-01": ("Ánh xạ IP–MAC thay đổi", "ARP", "high",
               "Đổi MAC lặp lại trong cửa sổ hoặc MAC gateway đã cấu hình thay đổi.", ARP_NOTE, ARP_ACTION),
    "ARP-02": ("Nhiều phản hồi ARP bất thường", "ARP", "medium",
               "Nhiều ARP Reply không ghép được yêu cầu hoặc MAC nguồn không khớp.", ARP_NOTE, ARP_ACTION),
    "ARP-03": ("Gratuitous ARP tăng cao", "ARP", "medium",
               "Thông báo ARP tự công bố cùng IP xuất hiện liên tiếp.", ARP_NOTE, ARP_ACTION),
    "TCP-01": ("Nhiều bắt tay TCP chưa hoàn thành", "TCP/IP", "high",
               "Nhiều SYN mới cùng đích, ít ACK hoàn tất và ít phản hồi hoặc tăng đột biến.",
               TCP_NOTE, TCP_ACTION),
    "DNS-01": ("Phản hồi DNS cần kiểm tra", "DNS", "medium",
               "Phản hồi mâu thuẫn, máy chủ ngoài danh sách tin cậy hoặc nhiều phản hồi chưa ghép.",
               DNS_NOTE, DNS_ACTION),
    "DNS-02": ("Mẫu truy vấn giống DNS tunneling", "DNS", "medium",
               "Nhiều nhãn khác nhau có cấu trúc bất thường kèm tín hiệu bổ sung.",
               "Dịch vụ đo từ xa, phần mềm bảo mật, bộ nhớ đệm CDN hoặc định danh truy vấn tự động.",
               "Đối chiếu ứng dụng trên thiết bị và nhật ký DNS. Kiểm tra quyền sử dụng tên miền."),
    "TCP-02": ("Kết nối tới nhiều cổng", "TCP/IP", "medium",
               "SYN mới từ một nguồn tới nhiều cổng của cùng một máy.",
               "Tác vụ quản trị, kiểm kê tài sản hoặc kiểm tra sức khỏe hợp lệ.", TCP_ACTION),
    "TCP-03": ("Nhiều gói đặt lại TCP", "TCP/IP", "medium",
               "Số RST từ cùng địa chỉ nguồn đạt ngưỡng.", TCP_NOTE, TCP_ACTION),
    "IP-01": ("Nhiều ICMP Echo Request", "TCP/IP", "medium",
              "Nhiều yêu cầu Echo cùng đích trong một cửa sổ.", "Kiểm tra sức khỏe tập trung.", TCP_ACTION),
    "IP-02": ("Lưu lượng UDP tập trung", "TCP/IP", "medium",
              "Nhiều gói UDP tới cùng địa chỉ và cổng.",
              "Truyền đa phương tiện, trò chơi hoặc QUIC.", TCP_ACTION),
    "DNS-03": ("Truy vấn DNS tăng cao", "DNS", "medium",
               "Nhiều truy vấn đến cùng máy chủ DNS.", "Cache lạnh hoặc nhiều máy sau NAT.", DNS_ACTION),
    "IP-03": ("Dung lượng tăng so với đường cơ sở", "TCP/IP", "medium",
              "Số byte từ một nguồn đạt ngưỡng và cao gấp bốn lần mức gần đây.",
              "Sao lưu, đồng bộ hoặc phân phối bản cập nhật.", TCP_ACTION),
    "IP-04": ("Giao thức ít gặp tăng nhanh", "TCP/IP", "low",
              "Sau giai đoạn quan sát, giao thức trước đó hiếm chiếm đa số ở một nguồn.",
              "Ứng dụng mới hoặc thay đổi lịch làm việc.", TCP_ACTION),
}


def remember(table, key, value, limit=8192):
    table[key] = value
    table.move_to_end(key)
    if len(table) > limit:
        table.popitem(last=False)


class Window:
    """Only retain measurements, never full packets. Each row expires once."""

    __slots__ = ("rows", "counts", "distinct", "since", "baseline", "periods")

    def __init__(self, ts):
        self.rows = deque()
        self.counts = Counter()
        self.distinct = Counter()
        self.since = ts
        self.baseline = {}
        self.periods = 0

    def add(self, ts, width, unique, values):
        if ts - self.since >= width:
            if ts - self.since > 2 * width:
                self.baseline.clear()
                self.periods = 0
            else:
                for key, value in self.counts.items():
                    self.baseline[key] = .75 * self.baseline.get(key, value) + .25 * value
                self.periods += 1
            self.since = ts
        while self.rows and ts - self.rows[0][0] >= width:
            _, token, old = self.rows.popleft()
            self.counts.subtract(old)
            if token is not None:
                self.distinct[token] -= 1
                if not self.distinct[token]:
                    del self.distinct[token]
        if unique is not None:
            self.distinct[unique] += 1
        self.rows.append((ts, unique, values))
        self.counts.update(values)


def domain_features(name):
    labels = name.split(".")
    prefix = "".join(labels[:-2])
    size = len(prefix)
    entropy = -sum((n / size) * log2(n / size) for n in Counter(prefix).values()) if size else 0
    unusual = sum(not ("a" <= c <= "z") for c in prefix) / size if size else 0
    longest = max(map(len, labels[:-2]), default=0)
    odd = (longest >= 24 or size >= 40 or len(labels) >= 7) and (entropy >= 3.5 or unusual >= .35)
    return {
        "length": len(name), "subdomains": max(len(labels) - 2, 0), "max_label": longest,
        "entropy": round(entropy, 3), "unusual_ratio": round(unusual, 3), "odd": odd,
    }


class RuleEngine:
    def __init__(self, config):
        self.width = config.get("window", 10)
        self.cooldown = config.get("cooldown", 30)
        self.thresholds = {**THRESHOLDS, **config.get("thresholds", {})}
        self.gateways = set(config.get("gateways", []))
        self.trusted = set(config.get("trusted_dns", []))
        self.windows, self.last = OrderedDict(), OrderedDict()
        self.bindings, self.requests, self.answers = OrderedDict(), OrderedDict(), OrderedDict()
        self.syns = OrderedDict()
        self.rows = self.evictions = 0
        self.watermark = float("-inf")
        self.count = Counter()
        self.events = []

    def window(self, key, ts, *, unique=None, **values):
        w = self.windows.pop(key, None) or Window(ts)
        self.rows -= len(w.rows)
        w.add(ts, self.width, unique, values)
        self.rows += len(w.rows)
        self.windows[key] = w
        while len(self.windows) > 8192 or self.rows > 65536:
            _, old = self.windows.popitem(last=False)
            self.rows -= len(old.rows)
            self.evictions += 1
        return w

    def emit(self, rule_id, packet, key, threshold, evidence, *, statistical=False, confidence="medium"):
        ts = packet["timestamp"]
        token = (rule_id, packet["interface"], packet["vlan"], key)
        if ts - self.last.get(token, float("-inf")) < self.cooldown:
            return
        remember(self.last, token, ts)
        title, category, severity, condition, alternatives, action = RULES[rule_id]
        self.count[category] += 1
        self.events.append({
            **context(packet), "rule_id": rule_id, "title": title, "category": category,
            "severity": severity, "condition": condition, "confidence": confidence,
            "threshold": threshold, "window": self.width, "evidence": evidence,
            "false_positives": alternatives, "recommendation": action,
            "source": "statistical" if statistical else "rule",
            "transaction_id": evidence.get("transaction_id", packet.get("details", {}).get("transaction_id")),
        })

    def arp(self, p, fields):
        ts = p["timestamp"]
        ip, target = p["src_ip"], p["dst_ip"]
        mac = first(fields.get("arp.src.hw_mac"))
        opcode = integer(fields.get("arp.opcode"))
        gratuitous = bool(ip and ip == target) or yes(first(fields.get("arp.isgratuitous")))
        row = dict(context(p), opcode=opcode, sender_mac=mac, target_mac=first(fields.get("arp.dst.hw_mac")),
                   gratuitous=gratuitous, previous_mac=None, changed=False)
        if not mac or not ip or ip == "0.0.0.0" or ts is None or opcode not in (1, 2):
            return row
        scope = p["interface"], p["vlan"]
        key = scope, ip
        previous = self.bindings.get(key)
        remember(self.bindings, key, (mac, ts))
        different = bool(previous and previous[0] != mac)
        row.update(previous_mac=previous[0] if previous else None, changed=different)
        if different:
            w = self.window(("arp", key), ts)
            threshold = 1 if ip in self.gateways else self.thresholds["arp_changes"]
            if len(w.rows) >= threshold:
                self.emit("ARP-01", p, ip, threshold, {
                    "ip": ip, "previous_mac": previous[0], "sender_mac": mac,
                    "previous_time": previous[1], "changes": len(w.rows), "gateway": ip in self.gateways,
                })
        if gratuitous:
            n = len(self.window(("garp", key), ts).rows)
            if n >= self.thresholds["gratuitous_arp"]:
                self.emit("ARP-03", p, ip, self.thresholds["gratuitous_arp"],
                          {"ip": ip, "announcements": n, "sender_mac": mac}, statistical=True)
        elif opcode == 1:
            remember(self.requests, (scope, ip, target), ts)
        elif opcode == 2:
            request = self.requests.pop((scope, target, ip), None)
            unmatched = request is None or not 0 <= ts - request <= self.width
            mismatch = bool(p["src_mac"] and p["src_mac"] != mac)
            row["matched_request"] = not unmatched
            if unmatched or mismatch:
                w = self.window(("arp_reply", key), ts, mismatch=int(mismatch))
                if len(w.rows) >= self.thresholds["arp_replies"]:
                    self.emit("ARP-02", p, ip, self.thresholds["arp_replies"], {
                        "ip": ip, "sender_mac": mac, "suspicious_replies": len(w.rows),
                        "source_mac_mismatches": w.counts["mismatch"],
                    }, confidence="medium" if w.counts["mismatch"] else "low")
        return row

    def _dns_response(self, p, row, scope):
        server, client, name, ts = row["server"], row["client"], row["domain"], p["timestamp"]
        idx = scope, client, server, name, row["query_type"]
        outside = bool(self.trusted and server and server not in self.trusted)
        ev = {k: row[k] for k in ("transaction_id", "domain", "client", "server", "query_frame",
                                 "answers", "ttls", "rcode", "matched")}
        ev["outside_trusted_dns"] = outside
        if row.get("conflict"):
            ev["conflict"] = row["conflict"]
        if row["matched"] and row["answers"] and not row["truncated"] and name:
            current = set(row["answers"])
            previous = self.answers.get(idx)
            if previous and 0 <= ts - previous[2] < min(previous[1], self.width):
                ev["disjoint_before_expiry"] = current.isdisjoint(previous[0])
                ev["ttl_drop"] = bool(row["ttls"] and min(row["ttls"]) < previous[1] / 10)
                if ev["disjoint_before_expiry"] and ev["ttl_drop"]:
                    ev["prior_answers"] = sorted(previous[0])
                    ev["prior_ttl"] = previous[1]
            if row["ttls"]:
                remember(self.answers, idx, (current, min(row["ttls"]), ts), limit=4096)
        unmatched = row["matched"] is False
        if unmatched:
            ev["unmatched"] = len(self.window(("dns_unmatched", scope, client, server), ts).rows)
        threshold = self.thresholds["dns_unmatched"]
        if outside or "conflict" in ev or ev.get("unmatched", 0) >= threshold:
            self.emit("DNS-01", p, (client, server, "conflict" in ev), 1 if outside or "conflict" in ev else threshold,
                      ev, confidence="medium" if "conflict" in ev else "low")

    def dns(self, p, row):
        if row["mdns"] or p["timestamp"] is None:
            return
        scope = p["interface"], p["vlan"]
        client, server, name, ts = row["client"], row["server"], row["domain"], p["timestamp"]
        if row["response"]:
            self._dns_response(p, row, scope)
        else:
            self.rate("DNS-03", "dns_flood", p, scope, server)
        if not name or not client or row["ambiguous"] or name.count(".") < 2:
            return
        if row["response"] and (not row["matched"] or row.get("repeat_response")):
            return
        suffix = ".".join(name.split(".")[-2:])
        features = domain_features(name)
        query = not row["response"]
        nbytes = p["length"] or 0
        w = self.window(("tunnel", scope, client, suffix), ts, unique=name if query else None,
                        queries=int(query), txt=int(query and row["query_type"] == "TXT"),
                        odd=int(query and features["odd"]), nx=int(row["rcode"] == "NXDOMAIN"),
                        response=int(not query), sent=nbytes if query else 0, received=0 if query else nbytes)
        c = w.counts
        n, k = c["queries"], len(w.distinct)
        if n < self.thresholds["dns_tunnel"] or k < .75 * n or c["odd"] < .6 * n:
            return
        spike = w.periods >= 2 and n >= 3 * max(1, w.baseline.get("queries", 0))
        if (c["txt"] >= .25 * n or c["nx"] >= .3 * n or c["odd"] >= .9 * n
                or spike or (c["response"] >= .5 * n and c["sent"] >= c["received"] * 1.5)):
            self.emit("DNS-02", p, (client, suffix), self.thresholds["dns_tunnel"], {
                "domain": name, "suffix": suffix, "transaction_id": row["transaction_id"],
                "unique_domains": k, **c, **{f"last_{k}": v for k, v in features.items()},
                "nx_ratio": c["nx"] / n, "txt_ratio": c["txt"] / n, "spike": spike,
                "previous_queries": w.baseline.get("queries"),
            }, statistical=True)

    def rate(self, code, name, p, scope, target):
        threshold = self.thresholds[name]
        w = self.window((code, scope, target), p["timestamp"])
        if len(w.rows) >= threshold:
            self.emit(code, p, target, threshold, {"packets": len(w.rows), "endpoint": target},
                      statistical=True, confidence="low")

    def _mature(self, ts):
        # Only score attempts after an observed grace period. Do not extrapolate at EOF.
        grace = min(1.0, self.width / 4)
        while self.syns:
            first_id = next(iter(self.syns))
            p = self.syns[first_id]
            if ts - p["timestamp"] < grace:
                return
            del self.syns[first_id]
            if ts - p["timestamp"] >= self.width:
                continue
            target = p["dst_ip"], p["dst_port"]
            key = "syn", p["interface"], p["vlan"], target
            w = self.window(key, p["timestamp"], syn=1, synack=int(p.get("synack", False)),
                            ack=int(p.get("complete", False)),
                            reset=int(p.get("reset", False) and not p.get("complete")))
            c = w.counts
            n = c["syn"]
            spike = w.periods >= 2 and n >= max(1, w.baseline["syn"]) * 3
            incomplete = n - c["ack"] - c["reset"]
            if (n >= self.thresholds["syn"] and incomplete >= .8 * n and
                    (c["synack"] <= .25 * n or spike) and c["ack"] <= .2 * n):
                self.emit("TCP-01", dict(p, timestamp=ts), target, self.thresholds["syn"], {
                    **c, "incomplete": incomplete, "grace": grace, "last_syn_at": p["timestamp"],
                    "spike": spike, "previous_syn": w.baseline.get("syn"),
                    "synack_rate": c["synack"] / n, "completion_rate": c["ack"] / n,
                }, confidence="medium" if c["synack"] else "low")

    def add(self, p):
        ts, src, dst = p["timestamp"], p["src_ip"], p["dst_ip"]
        if ts is None:
            return
        self.watermark = max(self.watermark, ts)
        self._mature(self.watermark)
        if not p["ip_version"] or not src or not dst or p["malformed"]:
            return
        scope, proto = (p["interface"], p["vlan"]), p["transport"]
        if proto == "TCP":
            stage = p.get("handshake")
            if stage == "syn":
                if len(self.syns) >= 32768:
                    self.evictions += 1
                remember(self.syns, p["flow_id"], context(p), 32768)
                w = self.window(("ports", scope, src, dst), ts, unique=p["dst_port"])
                if len(w.distinct) >= self.thresholds["ports"]:
                    self.emit("TCP-02", p, (src, dst), self.thresholds["ports"],
                              {"port_count": len(w.distinct), "sample": list(w.distinct)[:16]})
            elif stage and p["flow_id"] in self.syns:
                self.syns[p["flow_id"]][stage] = True
            if "RST" in p["flags"]:
                self.rate("TCP-03", "rst", p, scope, src)
        elif proto == "UDP":
            self.rate("IP-02", "udp", p, scope, (dst, p["dst_port"]))
        elif p["details"].get("icmp.type") == "8" or p["details"].get("icmpv6.type") == "128":
            self.rate("IP-01", "icmp", p, scope, dst)
        size = p["length"] or 0
        w = self.window(("source", scope, src), ts, size=size, packets=1, **{"p_" + str(proto): 1})
        if w.periods >= 2:
            baseline = w.baseline.get("size", 0)
            if w.counts["size"] >= max(self.thresholds["volume_bytes"], 4 * baseline):
                self.emit("IP-03", p, src, self.thresholds["volume_bytes"],
                          {"bytes": w.counts["size"], "baseline_bytes": baseline}, statistical=True)
            tag = "p_" + str(proto)
            n = w.counts["packets"]
            if (proto and n >= 100 and w.baseline["packets"] >= 100 and
                    w.baseline.get(tag, 0) < .01 * w.baseline["packets"] and w.counts[tag] >= .75 * n):
                self.emit("IP-04", p, (src, proto), 100, {
                    "protocol": proto, "share": w.counts[tag] / n,
                    "previous_share": w.baseline.get(tag, 0) / w.baseline["packets"],
                }, statistical=True, confidence="low")
