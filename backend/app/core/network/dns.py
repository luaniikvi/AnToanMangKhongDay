"""Match classic DNS transactions without relying on transaction ID alone."""

from collections import Counter, OrderedDict
from decimal import Decimal, InvalidOperation

from .packets import context, first, integer, yes
from .stats import Ranked, ratio

TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
    28: "AAAA", 33: "SRV", 43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY",
    64: "SVCB", 65: "HTTPS", 255: "ANY", 257: "CAA",
}
RCODES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET", 8: "NXRRSET",
    9: "NOTAUTH", 10: "NOTZONE",
}


def strings(text, limit=32):
    if not text:
        return []
    return [item[:255] for item in text.split(",", limit)[:limit] if item]


def qtype(raw):
    code = integer(raw)
    return TYPES.get(code, str(code) if code is not None else None)


def decode(fields, packet):
    response = yes(first(fields.get("dns.flags.response")))
    mdns = packet["protocol"] == "mDNS"
    names = [s.rstrip(".").lower() for s in strings(fields.get("dns.qry.name"))]
    types = [qtype(s) for s in strings(fields.get("dns.qry.type"))]
    code = integer(fields.get("dns.flags.rcode")) if response else None
    truncated = yes(first(fields.get("dns.flags.truncated")))
    answers = strings(fields.get("dns.a")) + strings(fields.get("dns.aaaa"))
    ttls = [integer(s) for s in strings(fields.get("dns.resp.ttl"))]
    targets = {key: strings(fields.get(key), 8) for key in (
        "dns.cname", "dns.ns", "dns.ptr.domain_name", "dns.mx.mail_exchange", "dns.srv.target",
    ) if fields.get(key)}
    row = {
        **context(packet), "transport": packet["transport"], "response": response,
        "transaction_id": integer(fields.get("dns.id")),
        "domain": names[0] if names else None,
        "query_type": types[0] if types else None, "query_class": integer(fields.get("dns.qry.class")),
        "client": packet["dst_ip" if response else "src_ip"],
        "server": packet["src_ip" if response else "dst_ip"],
        "client_port": packet["dst_port" if response else "src_port"],
        "server_port": packet["src_port" if response else "dst_port"],
        "rcode": RCODES.get(code, str(code) if code is not None else None),
        "answers": answers, "targets": targets, "ttls": [x for x in ttls if x is not None],
        "record_types": [qtype(s) for s in strings(fields.get("dns.resp.type"))],
        "truncated": truncated, "matched": None, "response_ms": None, "query_frame": None,
        "mdns": mdns,
        # -T fields flattens message boundaries, e.g. DNS over TCP or multiple questions.
        "ambiguous": len(names) > 1 or len(types) > 1 or "," in (fields.get("dns.id") or ""),
    }
    if row["ambiguous"]:
        row.update(names=names, types=types)
    return row


def key_for(row):
    return tuple(row[key] for key in (
        "interface", "vlan", "transport", "flow_id", "client", "client_port", "server", "server_port",
        "transaction_id", "domain", "query_type", "query_class",
    ))


class DNSAnalyzer:
    def __init__(self, config):
        self.timeout = config.get("dns_timeout", 15)
        self.limit = 8192
        self.pending = OrderedDict()
        self.domains, self.servers, self.clients = Ranked(8192), Ranked(), Ranked()
        self.types, self.codes, self.latency = Ranked(64), Ranked(64), Counter()
        self.count = Counter()

    def _match(self, row, ts, time_text):
        key = key_for(row)
        # VLAN and query class are optional when absent from both observations.
        if (row["ambiguous"] or ts is None or not row["domain"]
                or any(x is None for x in key[2:-1])):
            self.count["unpairable"] += 1
            return
        while self.pending:
            if ts - next(iter(self.pending.values()))["start"] <= self.timeout:
                break
            self.pending.popitem(last=False)
        prior = self.pending.get(key)
        if prior and not 0 <= ts - prior["start"] <= self.timeout:
            prior = None
        if not row["response"]:
            if prior and not prior["answered"]:
                self.count["retries"] += 1
                row["retry_of"] = prior["number"]
                return
            self.pending.pop(key, None)
            if len(self.pending) >= self.limit:
                self.pending.popitem(last=False)
                self.count["evictions"] += 1
            self.pending[key] = {"start": ts, "time": time_text, "number": row["number"], "answered": False}
            return
        row["matched"] = prior is not None
        if not prior:
            self.count["unmatched_responses"] += 1
            return
        row["query_frame"] = prior["number"]
        # Decimal subtraction preserves ns-scale differences at present-day epoch values.
        try:
            delay = (Decimal(time_text) - Decimal(prior["time"])) * 1000
            row["response_ms"] = float(delay)
        except (InvalidOperation, TypeError):
            row["response_ms"] = round((ts - prior["start"]) * 1000, 6)
        answers = tuple(sorted(set(row["answers"])))
        if prior["answered"]:
            row["repeat_response"] = True
            self.count["repeat_responses"] += 1
            if (not prior["truncated"] and not row["truncated"] and
                    (prior["rcode"] != row["rcode"] or
                     (answers and prior["answers"] and prior["answers"] != answers))):
                row["conflict"] = {"answers": list(prior["answers"]), "rcode": prior["rcode"],
                                   "number": prior["response_frame"]}
            return
        prior.update(answered=True, answers=answers, rcode=row["rcode"], truncated=row["truncated"],
                     response_frame=row["number"])
        self.count["matched"] += 1
        if row["rcode"]:
            self.count["success" if row["rcode"] == "NOERROR" else "failure"] += 1
        bucket = next((f"<{n}" for n in (1, 5, 20, 50, 100, 250, 1000) if row["response_ms"] < n),
                      "≥1000")
        self.latency[bucket] += 1

    def add(self, fields, packet):
        row = decode(fields, packet)
        side = "responses" if row["response"] else "queries"
        if row["mdns"]:
            self.count["mdns_" + side] += 1
            return row
        self.count[side] += 1
        if row["response"]:
            self.codes.add(row["rcode"])
        else:
            self.domains.add(row["domain"])
            self.servers.add(row["server"])
            self.clients.add(row["client"])
            self.types.add(row["query_type"])
        self._match(row, row["timestamp"], packet["time_epoch"])
        return row

    def summary(self):
        c = self.count
        total = c["success"] + c["failure"]
        return {
            **{k: c[k] for k in ("queries", "responses", "mdns_queries", "mdns_responses",
                                 "matched", "success", "failure", "retries", "repeat_responses",
                                 "unpairable", "unmatched_responses", "evictions")},
            "unanswered": c["queries"] - c["matched"] - c["retries"],
            "success_rate": ratio(c["success"], total), "failure_rate": ratio(c["failure"], total),
            "rcodes": dict(self.codes.values), "types": dict(self.types.values),
            "top_domains": self.domains.top(), "top_clients": self.clients.top(),
            "top_servers": self.servers.top(), "latency_ms": dict(self.latency),
            "cardinality_limited": any(item.overflow for item in (
                self.domains, self.clients, self.servers, self.types, self.codes,
            )),
        }
