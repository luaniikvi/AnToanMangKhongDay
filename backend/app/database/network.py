"""Bounded persistence and correlation. All writes use Store's single transaction owner."""
import base64
from collections import Counter
import json
import struct
import zlib

from ..config import MODEL_FEATURE_COUNT
from ..core.network.packets import context
from ..core.wireless import number
from ..services.errors import ServiceError, missing

VECTOR = struct.Struct(f"<I{4*MODEL_FEATURE_COUNT}s")
LIMITS = dict(packets=12000, flows=4096, dns=4096, arp=2048, events=2000, predictions=4096,
              incidents=1000, links=4096, devices=2048)
SORTS = set("""number timestamp interface vlan src_ip dst_ip src_port dst_port src_mac dst_mac
    protocol transport length flags domain query_type transaction_id response client server rcode
    response_ms answers opcode sender_mac target_mac gratuitous title category severity source
    sources score label version device packets bytes duration state flow_id basis start end
    fwd_bytes bwd_bytes queries peers baseline_bps latest_bps""".split())


def vector_payload(result):
    """Losslessly compress sparse float32; never serialize NaN as JSON."""
    if not result or not result.vectors:
        return None
    return base64.b64encode(zlib.compress(result.vectors, 1)).decode("ascii")


def save_vectors(conn, job, rows, payload, *, limit=None):
    if not payload or not rows or limit == 0:
        return
    data = zlib.decompress(base64.b64decode(payload))
    width = VECTOR.size - 4
    if len(data) != len(rows) * width:
        raise ServiceError("vector_count", "Số vector AWID không khớp với số mẫu.", 500)
    rows = rows[:limit]
    block = b"".join(VECTOR.pack(row["source_row"], data[i*width:(i+1)*width])
                     for i, row in enumerate(rows))
    conn.execute("INSERT INTO awid_vectors VALUES (?,?,?)", (job, rows[-1]["source_row"], zlib.compress(block, 3)))


def vectors(conn, data):
    result = []
    for (compressed,) in conn.execute(
            "SELECT block FROM awid_vectors WHERE job_id=? AND last_row>? ORDER BY last_row",
            (data["job_id"], data["after"])):
        inflater = zlib.decompressobj()
        block = inflater.decompress(compressed, VECTOR.size * 512 + 1)
        if not inflater.eof or len(block) % VECTOR.size or len(block) > VECTOR.size * 512:
            raise ServiceError("vector_block", "Khối đặc trưng AWID bị lỗi.", 409)
        for index, value in VECTOR.iter_unpack(block):
            if index > data["after"]:
                result.append((index, value))
                if len(result) == data["limit"]:
                    return result
    return result


def insert_rows(conn, job, kind, start, rows, encode):
    conn.executemany("INSERT INTO network_records VALUES (?,?,?,?)",
                     ((job, kind, i, encode(row)) for i, row in enumerate(rows, start)))


class NetworkSink:
    """One per job. Keep summaries complete when the detail budget fills."""
    def __init__(self, db, job, cancel):
        self.job, self.db, self.cancel = job, db, cancel
        self.counts = Counter()
        self.used = 0

    def __call__(self, tables):
        from .store import encode
        from ..core.analysis_types import check_cancel
        for kind, rows in tables.items():
            pending, size = [], 0
            def commit():
                check_cancel(self.cancel)
                if pending:
                    self.db.write("network_batch", dict(id=self.job, kind=kind, start=self.counts[kind]+1, rows=pending))
                    self.counts[kind] += len(pending)
                    pending.clear()
            for row in rows:
                if self.counts[kind] + len(pending) >= LIMITS[kind]:
                    break
                if kind == "events":
                    row["event_id"] = f"E{self.counts[kind]+len(pending)+1}"
                    row["confirmed"] = False
                length = len(encode(row).encode("utf8")) + 1
                if self.used + length > (18 if kind == "events" else 16)*1024**2:
                    break
                if size + length > self.db.config.db_request_bytes - 512 or len(pending) >= 512:
                    commit()
                    size = 0
                pending.append(row)
                size += length
                self.used += length
            commit()


def network_page(conn, data):
    from .queries import page, search
    key, kind = data["job_id"], data["table"]
    if kind not in LIMITS:
        raise missing("Network table")
    job = conn.execute("SELECT status FROM analysis_jobs WHERE id=?", (key,)).fetchone()
    if not job:
        raise missing("Analysis job")
    where, params = ["job_id=?", "kind=?"], [key, kind]
    search(where, params, data.get("q"), ("body",))
    for field in ("flow_id", "category", "source", "severity", "response", "protocol"):
        if data.get(field) not in (None, ""):
            where.append(f"json_extract(body,'$.{field}')=?")
            params.append(data[field])
    if data.get("ip"):
        where.append("? IN (json_extract(body,'$.src_ip'),json_extract(body,'$.dst_ip'))")
        params.append(data["ip"])
    for field, op in (("since", ">="), ("until", "<=")):
        if data.get(field) is not None:
            where.append(f"json_extract(body,'$.timestamp') {op} ?")
            params.append(data[field])
    sort = data.get("sort")
    if sort and sort not in SORTS:
        raise ServiceError("sort", "Trường sắp xếp không hợp lệ.", 422)
    order = f"json_extract(body,'$.{sort}')" if sort else "seq"
    order += " DESC,seq DESC" if data.get("desc") else " ASC,seq ASC"
    result = page(conn, "network_records", where, params, "body", order, data, lambda r:json.loads(r[0]))
    result["results_provisional"] = job[0] != "complete"
    return result


def correlate(events):
    """Group only time-adjacent observations sharing evidence in this session."""
    last, groups, membership = {}, [], {}
    for e in sorted(events, key=lambda item:item.get("timestamp") or 0):
        t = e.get("timestamp")
        if t is None:
            continue
        keys = []
        for k in ("flow_id", "src_ip", "src_mac", "bssid"):
            v = e.get(k)
            if v and v not in ("0.0.0.0", "::", "ff:ff:ff:ff:ff:ff"):
                keys.append((e.get("interface"), e.get("vlan"), k, v))
        if e.get("transaction_id") is not None and e.get("flow_id"):
            keys.insert(0, (e.get("interface"), e.get("vlan"), "dns", e["flow_id"], e["transaction_id"]))
        for key in keys:
            prior = last.get(key)
            if not prior or t-prior["timestamp"] > 30:
                continue
            if (e["source"],e.get("rule_id"),e["title"]) == (prior["source"],prior.get("rule_id"),prior["title"]):
                continue
            g = membership.get(prior["event_id"])
            if g is None:
                g = dict(prior, incident_id=f"I{len(groups)+1}", title="Dấu hiệu liên quan cần đối chiếu",
                         sources=[prior["source"]], event_ids=[prior["event_id"]], basis=[key[2]],
                         confirmed=False)
                for field in ("evidence","confidence","condition","threshold","rule_id","event_id","recommendation","false_positives","source"):
                    g.pop(field, None)
                groups.append(g)
                membership[prior["event_id"]] = g
            if len(g["event_ids"]) < 64:
                membership[e["event_id"]] = g
                g["event_ids"].append(e["event_id"])
                g["sources"] = sorted(set(g["sources"]) | {e["source"]})
                g["basis"] = sorted(set(g["basis"]) | {key[2]})
                g["last_timestamp"] = t
                levels = ("low", "medium", "high")
                g["severity"] = max(g["severity"], e["severity"], key=levels.index)
            break
        for key in keys:
            last[key] = e
    return groups


def finalize(conn, key, net, encode):
    counts = dict(conn.execute("SELECT kind,count(*) FROM network_records WHERE job_id=? GROUP BY kind", (key,)))
    events = [json.loads(r[0]) for r in conn.execute(
        "SELECT body FROM network_records WHERE job_id=? AND kind='events' ORDER BY seq", (key,))]
    wifi = []
    for alert in conn.execute("SELECT * FROM alerts WHERE job_id=? AND origin='automatic_policy' ORDER BY first_source_row", (key,)):
        evidence = json.loads(alert["evidence_json"])
        first = evidence["samples"][0]
        packet = conn.execute("SELECT body FROM network_records WHERE job_id=? AND kind='packets' AND seq=?",
                              (key, alert["first_source_row"])).fetchone()
        p = json.loads(packet[0]) if packet else {}
        anchor = context(p) if p and p["number"] == alert["first_source_row"] else dict(
            number=alert["first_source_row"], timestamp=number(first.get("source_timestamp")), bssid=first.get("bssid"))
        wifi.append(dict(anchor, event_id=alert["id"], title=alert["title"], source="wifi_ai", category="Wi-Fi",
                         severity=alert["severity"], confirmed=False, condition=alert["basis"],
                         evidence={k:evidence.get(k) for k in ("sample_count","score_min","peak_window_count","coverage_min")},
                         false_positives="Khác môi trường AWID hoặc thiếu dữ liệu vô tuyến.",
                         recommendation="Kiểm tra các khung gốc và nhật ký của điểm truy cập."))
    if wifi:
        net["alerts"]["Wi-Fi"] = net["alerts"].get("Wi-Fi", 0) + len(wifi)
        insert_rows(conn, key, "events", len(events)+1, wifi, encode)
        events.extend(wifi)
    groups = correlate(events)
    insert_rows(conn, key, "incidents", 1, groups[:LIMITS["incidents"]], encode)
    counts.update(events=len(events), incidents=min(len(groups), LIMITS["incidents"]))
    net.update(retained=counts, incidents=len(groups))
