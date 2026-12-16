"""Passive analysis for one capture. Call drain after every input batch."""

from .dns import DNSAnalyzer
from .flows import FlowTable
from .packets import normalize
from .rules import THRESHOLDS, RuleEngine
from .stats import Statistics

__all__ = ["NetworkAnalyzer", "THRESHOLDS"]


class NetworkAnalyzer:
    def __init__(self, config=None):
        config = config or {}
        self.stats = Statistics(config)
        self.flows = FlowTable(config)
        self.dns = DNSAnalyzer(config)
        self.rules = RuleEngine(config)
        self._dns, self._arp = [], []
        self._finished = False

    def feed(self, fields):
        if self._finished:
            raise RuntimeError("Capture already finalized")
        packet = normalize(fields)
        if not packet["malformed"]:
            self.flows.add(packet)
        self.rules.add(packet)
        query = False
        if not packet["malformed"]:
            if packet["protocol"] == "ARP":
                self._arp.append(self.rules.arp(packet, fields))
            if packet["protocol"] in ("DNS", "mDNS") and fields.get("dns.flags.response"):
                row = self.dns.add(fields, packet)
                query = not row["mdns"] and not row["response"]
                self._dns.append(row)
                packet["details"].update(domain=row["domain"], transaction_id=row["transaction_id"],
                                         query_type=row["query_type"], response=row["response"])
                self.rules.dns(packet, row)
        self.stats.add(packet, query)
        return packet

    def drain(self, final=False):
        """Return new rows once. Only closed flows are eligible for ML."""
        if final:
            self._finished = True
        result = {
            "flows": self.flows.drain(final), "dns": self._dns, "arp": self._arp,
            "events": self.rules.events,
        }
        self._dns, self._arp, self.rules.events = [], [], []
        return result

    def summary(self):
        return {
            **self.stats.summary(), "flows": self.flows.total, "active_flows": len(self.flows.active),
            "evicted_flows": self.flows.evicted, "dns": self.dns.summary(),
            "alerts": dict(self.rules.count), "rule_evictions": self.rules.evictions,
        }
