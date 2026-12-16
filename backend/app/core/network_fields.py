"""Allowlist for passive dissection. Optional fields are intersected with -G fields."""

NETWORK_FIELDS = frozenset("""
wlan.wep.iv wlan.fc.type wlan.fc.subtype wlan.fc.protected wlan.sa wlan.da wlan.ta wlan.ra wlan.bssid wlan.ssid
wlan.fixed.capabilities.privacy wlan.rsn.version wlan.rsn.akms.type wlan.rsn.pcs.type wlan.rsn.gcs.type
wlan.rsn.akms.oui wlan.rsn.pcs.oui wlan.rsn.gcs.oui wlan.rsn.capabilities.mfpc wlan.rsn.capabilities.mfpr
wlan.wfa.ie.wpa.version wlan.wfa.ie.wpa.mcs.type wlan.wfa.ie.wpa.ucs.type wlan.wfa.ie.wpa.akms.type
wlan.wfa.ie.wpa.mcs.oui wlan.wfa.ie.wpa.ucs.oui wlan.wfa.ie.wpa.akms.oui
frame.number frame.time_epoch frame.cap_len frame.len frame.encap_type frame.protocols
frame.section_number frame.interface_name frame.interface_id eth.src eth.dst vlan.id
ip.src ip.dst ip.ttl ipv6.src ipv6.dst ipv6.hlim
tcp.srcport tcp.dstport tcp.seq tcp.ack tcp.flags tcp.len tcp.stream
tcp.flags.syn tcp.flags.ack tcp.flags.reset tcp.flags.fin tcp.flags.push tcp.flags.urg
tcp.flags.ece tcp.flags.cwr tcp.window_size_value tcp.window_size
tcp.analysis.ack_rtt tcp.analysis.duplicate_ack tcp.analysis.out_of_order
tcp.analysis.zero_window tcp.analysis.retransmission tcp.analysis.fast_retransmission
tcp.analysis.spurious_retransmission udp.srcport udp.dstport udp.length udp.stream
sctp.srcport sctp.dstport icmp.type icmp.code icmpv6.type icmpv6.code
arp.opcode arp.src.proto_ipv4 arp.dst.proto_ipv4 arp.src.hw_mac arp.dst.hw_mac arp.isgratuitous
dhcp.option.dhcp dhcpv6.msgtype dns.flags.response dns.flags.rcode dns.flags.truncated
dns.id dns.qry.name dns.qry.type dns.qry.class dns.a dns.aaaa dns.resp.ttl dns.count.answers
dns.resp.type dns.resp.name dns.cname dns.ns dns.ptr.domain_name dns.mx.mail_exchange dns.srv.target
http.request.method http.response.code tls.handshake.type tls.record.version quic.version ntp.flags.mode
""".split())

NETWORK_REQUIRED = {
    "frame.len": "FT_UINT32", "frame.cap_len": "FT_UINT32", "frame.protocols": "FT_STRING",
    "ip.src": "FT_IPv4", "ip.dst": "FT_IPv4", "ipv6.src": "FT_IPv6", "ipv6.dst": "FT_IPv6",
    "tcp.srcport": "FT_UINT16", "tcp.dstport": "FT_UINT16",
    "udp.srcport": "FT_UINT16", "udp.dstport": "FT_UINT16",
}
