"""Project only public packet metadata. Never pass these values to AWID."""

from math import isfinite

FLAGS = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
ERRORS = ("retransmission", "duplicate_ack", "out_of_order", "zero_window")
CONTEXT = (
    "number", "timestamp", "interface", "vlan", "flow_id", "src_ip", "dst_ip",
    "src_mac", "dst_mac", "src_port", "dst_port", "protocol", "bssid",
)
METADATA = (
    "ip.ttl", "ipv6.hlim", "icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code",
    "dhcp.option.dhcp", "dhcpv6.msgtype", "http.request.method", "http.response.code",
    "tls.handshake.type", "tls.record.version", "quic.version", "ntp.flags.mode",
    "wlan.fc.type", "wlan.fc.subtype", "wlan.fc.protected", "radiotap.dbm_antsignal",
    "radiotap.channel.freq", "wlan_radio.channel", "wlan.ta", "wlan.ra",
)
LAYERS = {
    "ip": "IPv4", "ipv6": "IPv6", "icmpv6": "ICMPv6", "mdns": "mDNS",
    "eth": "Ethernet", "wlan": "802.11", "radiotap": "Radiotap",
    "dhcpv6": "DHCPv6", "tls": "TLS", "quic": "QUIC",
}
SKIP = {"data", "data-text-lines", "ethertype", "tcp.segments", "tcp.segment",
        "wlan_radio", "_ws.malformed", "_ws.expert", "tcp.analysis"}


def context(packet):
    return {key: packet[key] for key in CONTEXT}


def first(text):
    return text.partition(",")[0] if text else None


def integer(text):
    value = first(text)
    if not value or len(value) > 24:
        return None
    try:
        return int(value, 16 if value.lower().startswith("0x") else 10)
    except ValueError:
        return None


def decimal(text):
    try:
        value = float(first(text))
        if isfinite(value):
            return value
    except (ValueError, TypeError, OverflowError):
        pass
    return None


def yes(value):
    return value in ("1", "True", "true")


def layer_name(layer):
    return LAYERS.get(layer, layer.upper())


def normalize(fields):
    """Use outermost IP and transport. Do not mistake an ICMP quotation for TCP."""
    get = fields.get
    layers = [s[:48] for s in (get("frame.protocols") or "").split(":")[:48] if s]
    ip = next((s for s in layers if s in ("ip", "ipv6")), None)
    if not ip:
        ip = "ip" if get("ip.src") else "ipv6" if get("ipv6.src") else None
    arp = bool(get("arp.opcode") or "arp" in layers)
    if arp:
        src, dst = first(get("arp.src.proto_ipv4")), first(get("arp.dst.proto_ipv4"))
    elif ip:
        src, dst = first(get(ip + ".src")), first(get(ip + ".dst"))
    else:
        src = dst = None
    kind = next((s for s in layers if s in ("tcp", "udp", "icmp", "icmpv6", "sctp")), None)
    if not kind:
        for label, key in (("tcp", "tcp.srcport"), ("udp", "udp.srcport"),
                           ("icmp", "icmp.type"), ("icmpv6", "icmpv6.type")):
            if get(key):
                kind = label
                break
    transport = layer_name(kind) if kind else None
    sport = integer(get(kind + ".srcport")) if kind else None
    dport = integer(get(kind + ".dstport")) if kind else None
    flags, errors = [], []
    details = {k: get(k)[:96] for k in METADATA if get(k)}
    if kind == "tcp":
        mask = integer(get("tcp.flags"))
        for i, flag in enumerate(FLAGS):
            key = {"RST": "reset", "PSH": "push"}.get(flag, flag.lower())
            if (mask is not None and mask & (1 << i)) or yes(first(get("tcp.flags." + key))):
                flags.append(flag)
        errors = [e for e in ERRORS if get("tcp.analysis." + e)]
        if "retransmission" not in errors and (
            get("tcp.analysis.fast_retransmission") or get("tcp.analysis.spurious_retransmission")
        ):
            errors.append("retransmission")
        for key in ("tcp.seq", "tcp.ack", "tcp.len", "tcp.stream",
                    "tcp.window_size", "tcp.window_size_value"):
            if get(key):
                details[key] = integer(get(key))
        if get("tcp.analysis.ack_rtt"):
            details["tcp.analysis.ack_rtt"] = decimal(get("tcp.analysis.ack_rtt"))
    elif kind == "udp":
        for key in ("udp.length", "udp.stream"):
            if get(key):
                details[key] = integer(get(key))
    dns = bool(get("dns.flags.response")) and kind in ("tcp", "udp")
    mdns = "mdns" in layers or (dns and 5353 in (sport, dport))
    stack = [layer_name(s) for s in layers if s not in SKIP]
    if not stack:
        stack = [s for s in (
            "Ethernet" if get("eth.src") else None,
            "802.11" if get("wlan.fc.type") else None,
            layer_name(ip) if ip else None, transport,
        ) if s]
    if kind in ("icmp", "icmpv6"):
        # The reported stack still contains encapsulated error context.
        primary = transport
    elif arp:
        primary = "ARP"
    elif dns:
        primary = "mDNS" if mdns else "DNS"
    else:
        primary = stack[-1] if stack else "Unknown"
    if primary not in stack:
        stack.append(primary)
    iid = first(get("frame.interface_id"))
    name = (get("frame.interface_name") or "")[:96]
    interface = name + (f"#{iid}" if iid is not None else "")
    section = first(get("frame.section_number"))
    if section:
        interface = f"{section}/{interface}"
    return {
        "number": integer(get("frame.number")), "timestamp": decimal(get("frame.time_epoch")),
        "time_epoch": first(get("frame.time_epoch")), "length": integer(get("frame.len")),
        "capture_length": integer(get("frame.cap_len")), "interface": interface,
        "encapsulation": integer(get("frame.encap_type")), "vlan": first(get("vlan.id")),
        "src_mac": first(get("eth.src") or get("wlan.sa") or get("arp.src.hw_mac")),
        "dst_mac": first(get("eth.dst") or get("wlan.da") or get("arp.dst.hw_mac")),
        "bssid": first(get("wlan.bssid")), "src_ip": src, "dst_ip": dst,
        "ip_version": 4 if ip == "ip" else 6 if ip == "ipv6" else None,
        "protocol": primary, "stack": stack, "transport": transport,
        "src_port": sport, "dst_port": dport, "flags": flags, "tcp_errors": errors,
        "details": details, "flow_id": None, "malformed": bool(get("_ws.malformed")),
    }
