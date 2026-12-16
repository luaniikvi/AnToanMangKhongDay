"""Offline observations only. No interface access and no generated traffic."""

import json
import unittest

from backend.app.core.network import NetworkAnalyzer
from backend.app.core.network.packets import normalize
from backend.app.core.network.rules import domain_features


def packet(number, ts=None, *, reverse=False, proto="tcp", sport=40001, dport=443, flags=2, **extra):
    src, dst = "192.0.2.7", "198.51.100.3"
    a, b = "02:00:00:00:00:01", "02:00:00:00:00:02"
    if reverse:
        src, dst, sport, dport, a, b = dst, src, dport, sport, b, a
    fields = {
        "frame.number": str(number), "frame.time_epoch": str(ts if ts is not None else number),
        "frame.protocols": f"eth:ethertype:ip:{proto}", "frame.len": "100", "frame.cap_len": "90",
        "eth.src": a, "eth.dst": b, "ip.src": src, "ip.dst": dst, "frame.interface_id": "0",
    }
    if proto in ("tcp", "udp"):
        fields.update({proto + ".srcport": str(sport), proto + ".dstport": str(dport)})
    if proto == "tcp":
        fields["tcp.flags"] = hex(flags)
    return {**fields, **extra}


def dns(number, ts, name="example.org", *, response=False, sport=43000, **extra):
    return packet(number, ts, proto="udp", sport=sport, dport=53, reverse=response, **{
        "frame.protocols": "eth:ethertype:ip:udp:dns", "dns.id": "0x0a09",
        "dns.flags.response": "1" if response else "0", "dns.qry.name": name,
        "dns.qry.type": "1", "dns.flags.rcode": "0" if response else "",
        **extra,
    })


def arp(number, mac, **extra):
    return {
        "frame.number": str(number), "frame.time_epoch": str(number), "frame.protocols": "eth:arp",
        "frame.len": "60", "eth.src": mac, "arp.opcode": "2", "arp.src.hw_mac": mac,
        "arp.src.proto_ipv4": "192.0.2.2", "arp.dst.proto_ipv4": "192.0.2.9", **extra,
    }


class PacketTests(unittest.TestCase):
    def test_flags_privacy(self):
        p = normalize(packet(1, flags=255, **{
            "tcp.seq": "101", "tcp.ack": "1", "tcp.analysis.retransmission": "1",
            "tcp.analysis.ack_rtt": "0.002", "tcp.window_size": "43211", "tcp.len": "0",
            "http.cookie": "DO_NOT_STORE", "tcp.payload": "DO_NOT_STORE", "http.request.method": "GET",
        }))
        self.assertEqual(set(p["flags"]), set("ACK SYN RST PSH FIN URG ECE CWR".split()))
        self.assertEqual(p["details"]["tcp.seq"], 101)
        self.assertEqual(p["details"]["tcp.analysis.ack_rtt"], .002)
        self.assertEqual(p["tcp_errors"], ["retransmission"])
        self.assertNotIn("DO_NOT_STORE", json.dumps(p))

    def test_ipv6_udp_layers_and_rates(self):
        analyzer = NetworkAnalyzer({"local_networks": ["2001:db8::/64"]})
        for i in range(2):
            p = analyzer.feed({
                "frame.number": str(i + 1), "frame.len": "80", "frame.time_epoch": str(i),
                "frame.protocols": "eth:ethertype:ipv6:udp:quic", "ipv6.src": "2001:db8::1",
                "ipv6.dst": "2001:db8:1::1", "udp.srcport": "45678", "udp.dstport": "443",
                "udp.length": "40", "udp.stream": "7", "quic.version": "0x00000001",
            })
        self.assertEqual(p["details"]["udp.length"], 40)
        self.assertEqual(p["ip_version"], 6)
        summary = analyzer.summary()
        self.assertEqual(summary["protocols"], {"QUIC": 2})
        self.assertEqual(summary["layers"]["IPv6"], 2)
        self.assertEqual(summary["layers"]["UDP"], 2)
        self.assertEqual(summary["directions"], {"outbound": 2})
        self.assertEqual(summary["bits_per_second"], 1280)
        self.assertEqual(summary["flows"], 1)
        self.assertEqual(summary["dns"]["queries"], 0)

    def test_icmp_quoted_segment_is_not_tcp(self):
        p = normalize(packet(1, **{"frame.protocols": "eth:ip:icmp:ip:tcp", "icmp.type": "3",
                                   "ip.src": "192.0.2.9,198.51.100.3"}))
        self.assertEqual((p["protocol"], p["src_ip"], p["src_port"]), ("ICMP", "192.0.2.9", None))
        self.assertEqual(p["flags"], [])

    def test_management_no_ip_and_missing_time(self):
        analyzer = NetworkAnalyzer()
        p = analyzer.feed({"frame.protocols": "radiotap:wlan_radio:wlan", "wlan.fc.type": "0",
                           "frame.len": "55", "wlan.fc.subtype": "8"})
        self.assertIsNone(p["src_ip"])
        self.assertEqual(p["protocol"], "802.11")
        self.assertEqual(analyzer.summary()["untimed"], 1)
        self.assertIsNone(analyzer.summary()["packets_per_second"])

    def test_timeline_coarsens_and_conserves(self):
        analyzer = NetworkAnalyzer()
        for i in range(500):
            analyzer.feed(packet(i, i - 100))
        summary = analyzer.summary()
        self.assertLessEqual(len(summary["timeline"]), 120)
        self.assertEqual(sum(x["packets"] for x in summary["timeline"]), 500)
        self.assertEqual(sum(x["bytes"] for x in summary["timeline"]), 50000)
        self.assertEqual(sum(summary["protocols"].values()), 500)
        json.dumps(summary, allow_nan=False)


class FlowTests(unittest.TestCase):
    def test_conversation_and_features(self):
        analyzer = NetworkAnalyzer()
        first = analyzer.feed(packet(1, 0, **{"tcp.seq": "100"}))
        self.assertEqual(analyzer.drain()["flows"], [])
        reply = analyzer.feed(packet(2, .25, reverse=True, flags=18, **{
            "tcp.ack": "101", "tcp.seq": "200", "frame.len": "160",
        }))
        last = analyzer.feed(packet(3, 2.25, flags=16, **{
            "tcp.ack": "201", "tcp.analysis.fast_retransmission": "1",
        }))
        self.assertEqual(first["flow_id"], reply["flow_id"])
        self.assertEqual(last["flow_id"], first["flow_id"])
        flow, = analyzer.drain(final=True)["flows"]
        self.assertEqual((flow["state"], flow["packets"], flow["bytes"]), ("established", 3, 360))
        self.assertEqual((flow["fwd_bytes"], flow["bwd_bytes"]), (200, 160))
        self.assertEqual(flow["length_mean"], 120)
        self.assertAlmostEqual(flow["length_std"], 800**.5)
        self.assertEqual(flow["iat_mean"], 1.125)
        self.assertEqual(flow["active_time"], .25)
        self.assertEqual(flow["idle_time"], 2)
        self.assertEqual(flow["syn_ack_ratio"], 1)
        self.assertEqual(flow["retransmissions"], 1)
        self.assertEqual(analyzer.drain(final=True)["flows"], [])
        with self.assertRaises(RuntimeError):
            analyzer.feed(packet(4))

    def test_scope_timeout_and_capacity(self):
        analyzer = NetworkAnalyzer({"max_flows": 2, "flow_timeout": 5})
        analyzer.feed(packet(1))
        analyzer.feed(packet(2, **{"vlan.id": "7"}))
        analyzer.feed(packet(3, **{"frame.interface_id": "1"}))
        self.assertEqual(analyzer.summary()["active_flows"], 2)
        self.assertEqual(analyzer.drain()["flows"][0]["end_reason"], "capacity")
        analyzer.feed(packet(4, 10))
        self.assertEqual([f["end_reason"] for f in analyzer.drain()["flows"]], ["timeout", "timeout"])
        self.assertEqual(analyzer.summary()["flows"], 4)

    def test_reset_and_missing_return_path(self):
        analyzer = NetworkAnalyzer()
        analyzer.feed(packet(1))
        analyzer.feed(packet(2, reverse=True, flags=20))
        flow, = analyzer.drain()["flows"]
        self.assertIs(flow["handshake_completed"], False)
        analyzer.feed(packet(3))
        flow, = analyzer.drain(final=True)["flows"]
        self.assertIsNone(flow["handshake_completed"])
        self.assertIsNone(flow["bytes_per_second"])
        self.assertIsNone(flow["upload_download_ratio"])


class DNSTests(unittest.TestCase):
    def test_transaction_context_and_details(self):
        a = NetworkAnalyzer()
        a.feed(dns(1, 10, "Example.ORG."))
        a.feed(dns(2, 10.001, sport=49000))
        a.feed(dns(3, 10.002, response=True, **{"vlan.id": "3"}))
        a.feed(dns(4, 10.003, "different.example", response=True))
        a.feed(dns(5, 10.004, response=True, **{"dns.qry.type": "28"}))
        a.feed(dns(6, 10.005, response=True, **{
            "dns.a": "192.0.2.1,192.0.2.3", "dns.aaaa": "2001:db8::1", "dns.resp.ttl": "60,120,90",
        }))
        a.feed(dns(7, 10.006, response=True, sport=49000, **{"dns.flags.rcode": "3"}))
        rows = a.drain()["dns"]
        self.assertEqual([r["matched"] for r in rows[2:]], [False, False, False, True, True])
        self.assertEqual((rows[5]["query_frame"], rows[5]["response_ms"]), (1, 5))
        self.assertEqual(rows[5]["ttls"], [60, 120, 90])
        self.assertEqual(len(rows[5]["answers"]), 3)
        self.assertEqual(rows[-1]["query_frame"], 2)
        self.assertEqual(rows[-1]["rcode"], "NXDOMAIN")
        result = a.summary()["dns"]
        self.assertEqual((result["queries"], result["responses"], result["unanswered"]), (2, 5, 0))
        self.assertEqual(result["success_rate"], .5)

    def test_timestamp_precision_and_expired_transport_context(self):
        a = NetworkAnalyzer({"flow_timeout": 1, "dns_timeout": 10})
        a.feed(dns(1, "1700000000.000000101"))
        a.feed(dns(2, "1700000000.001000101", response=True))
        self.assertEqual(a.drain()["dns"][1]["response_ms"], 1)
        a.feed(dns(3, "1700000001.000000000"))
        a.feed(dns(4, "1700000003.000000000", response=True))
        self.assertIs(a.drain()["dns"][1]["matched"], False)

    def test_retries_ambiguous_and_mdns(self):
        a = NetworkAnalyzer({"dns_timeout": 2})
        for i in (1, 2):
            a.feed(dns(i, i))
        a.feed(dns(3, 4, response=True))
        a.feed(dns(4, 5, **{"frame.protocols": "eth:ip:udp:mdns"}))
        a.feed(dns(5, 6, **{"dns.qry.name": "a.example,b.example", "dns.qry.type": "1,28"}))
        summary = a.summary()["dns"]
        self.assertEqual(summary["retries"], 1)
        self.assertEqual(summary["unanswered"], 2)
        self.assertEqual(summary["mdns_queries"], 1)
        self.assertEqual(summary["unpairable"], 1)
        self.assertEqual(summary["matched"], 0)
        self.assertEqual(summary["queries"], 3)

    def test_repeat_response_conflict_and_cdn(self):
        a = NetworkAnalyzer()
        a.feed(dns(1, 0))
        a.feed(dns(2, .1, response=True, **{"dns.a": "192.0.2.5", "dns.resp.ttl": "90"}))
        a.feed(dns(3, .2))
        a.feed(dns(4, .3, response=True, **{"dns.a": "192.0.2.6", "dns.resp.ttl": "1"}))
        self.assertEqual(a.drain()["events"], [])
        a.feed(dns(5, .4, response=True, **{"dns.a": "192.0.2.1"}))
        event, = a.drain()["events"]
        self.assertEqual(event["rule_id"], "DNS-01")
        self.assertEqual(event["evidence"]["conflict"]["number"], 4)
        self.assertEqual(a.summary()["dns"]["matched"], 2)

    def test_allowlist_and_tunnel_signals(self):
        a = NetworkAnalyzer({"trusted_dns": ["192.0.2.43"], "thresholds": {"dns_tunnel": 3}})
        a.feed(dns(1, 0, response=True))
        self.assertEqual(a.drain()["events"][0]["confidence"], "low")
        for i in range(3):
            a.feed(dns(i + 2, .1 + i, f"www{i}.example.org", **{"dns.qry.type": "16"}))
        self.assertEqual(a.drain()["events"], [])
        for i in range(3):
            a.feed(dns(i + 5, 15 + i, f"abcdef0123456789pqrstuvw{i}.example.org", **{"dns.qry.type": "16"}))
        event, = a.drain()["events"]
        self.assertEqual(event["rule_id"], "DNS-02")
        self.assertEqual(event["evidence"]["unique_domains"], 3)
        self.assertIs(domain_features("example.org")["odd"], False)


class RuleTests(unittest.TestCase):
    def test_arp_context_and_dedup(self):
        a = NetworkAnalyzer()
        m1, m2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
        a.feed(arp(1, m1))
        a.feed(arp(2, m2, **{"vlan.id": "1"}))
        a.feed(arp(3, m2))
        self.assertEqual(a.drain()["events"], [])
        a.feed(arp(4, m1))
        a.feed(arp(5, m2))
        rows = a.drain()
        self.assertEqual(rows["arp"][1]["previous_mac"], m1)
        self.assertEqual([e["rule_id"] for e in rows["events"]], ["ARP-01"])

    def test_gateway_and_gratuitous(self):
        a = NetworkAnalyzer({"gateways": ["192.0.2.2"], "thresholds": {"gratuitous_arp": 2}})
        a.feed(arp(1, "02:00:00:00:00:01", **{"arp.isgratuitous": "1"}))
        a.feed(arp(2, "02:00:00:00:00:02", **{"arp.isgratuitous": "1"}))
        self.assertEqual({r["rule_id"] for r in a.drain()["events"]}, {"ARP-01", "ARP-03"})

    def test_tcp_grace_and_handshake(self):
        for completed in (False, True):
            a = NetworkAnalyzer({"thresholds": {"syn": 3}})
            for i in range(3):
                port = 2000 + i
                a.feed(packet(3 * i, .1 * i, sport=port))
                if completed:
                    a.feed(packet(3 * i + 1, .1 * i + .01, sport=port, flags=18, reverse=True))
                    a.feed(packet(3 * i + 2, .1 * i + .02, sport=port, flags=16))
            self.assertEqual(a.drain()["events"], [])
            a.feed(packet(12, 2, proto="udp"))
            self.assertEqual([e["rule_id"] for e in a.drain()["events"]], [] if completed else ["TCP-01"])

    def test_retransmitted_syn_is_one_attempt(self):
        a = NetworkAnalyzer({"thresholds": {"syn": 2}})
        for i in range(10):
            a.feed(packet(i, i / 10, **{"tcp.analysis.retransmission": "1"}))
        a.feed(packet(10, 2, proto="udp"))
        self.assertEqual(a.drain()["events"], [])

    def test_volume_and_rare_protocol_need_baseline(self):
        a = NetworkAnalyzer({"window": 1, "thresholds": {"volume_bytes": 20000}})
        for period in range(2):
            for i in range(100):
                a.feed(packet(period * 100 + i, period + i / 200))
        self.assertEqual(a.drain()["events"], [])
        for i in range(100):
            a.feed(packet(200 + i, 2 + i / 200, proto="udp", **{"frame.len": "500"}))
        self.assertEqual({e["rule_id"] for e in a.drain()["events"]}, {"IP-03", "IP-04"})

    def test_arp_replies_and_dns_rate_thresholds(self):
        a = NetworkAnalyzer({"thresholds": {"arp_replies": 2, "dns_flood": 2, "dns_unmatched": 2}})
        for i in range(2):
            a.feed(arp(i + 1, "02:00:00:00:00:02"))
            a.feed(dns(i + 3, i + 1.1, sport=40001))
            a.feed(dns(i + 5, i + 1.2, response=True, sport=41001))
        alerts = a.drain()["events"]
        self.assertEqual({e["rule_id"] for e in alerts}, {"ARP-02", "DNS-03", "DNS-01"})
        self.assertTrue(all(e["transaction_id"] == 0x0a09 for e in alerts if e["category"] == "DNS"))

    def test_defensive_rates_and_window_expiry(self):
        a = NetworkAnalyzer({"window": 3, "thresholds": {"udp": 2, "icmp": 2, "ports": 2, "rst": 2}})
        a.feed(packet(1, 0, proto="udp"))
        a.feed(packet(2, 4, proto="udp"))
        self.assertEqual(a.drain()["events"], [])
        for i in (0, 1):
            ts = 4.1 + .2 * i
            a.feed(packet(3 + i, ts, proto="udp"))
            a.feed(packet(5 + i, ts, proto="icmp", **{"icmp.type": "8"}))
            a.feed(packet(7 + i, ts, dport=8000 + i))
            a.feed(packet(9 + i, ts, flags=4))
        self.assertEqual({e["rule_id"] for e in a.drain()["events"]},
                         {"IP-01", "IP-02", "TCP-02", "TCP-03"})


if __name__ == "__main__":
    unittest.main()
