"""Presentation of session facts and bounded evidence, with no new inference."""

from collections import Counter
from datetime import datetime, timezone
import json

from .report_summary import MODES, PRIORITY, UNKNOWN, analyze, date_text, percent

TABLES = {
    "packets": ("Network Packets", "number time_epoch timestamp interface encapsulation vlan "
                "src_mac dst_mac bssid src_ip src_port dst_ip dst_port ip_version protocol transport "
                "length capture_length flags flow_id flow_direction direction tcp_errors stack malformed visibility details"),
    "flows": ("Network Flows", "flow_id start end interface vlan src_ip src_port dst_ip dst_port "
              "protocol state end_reason duration packets bytes fwd_packets bwd_packets fwd_bytes bwd_bytes "
              "packets_per_second bytes_per_second length_min length_max length_mean length_std "
              "iat_min iat_max iat_mean iat_std flags retransmissions active_time idle_time "
              "syn_ack_ratio upload_download_ratio handshake_completed out_of_order_timestamps"),
    "dns": ("DNS Queries and Responses", "number timestamp interface vlan flow_id transport client client_port "
            "server server_port domain query_type query_class transaction_id response rcode matched "
            "query_frame response_ms answers record_types targets ttls mdns ambiguous retry_of "
            "repeat_response conflict truncated"),
    "arp": ("ARP Observations", "number timestamp interface vlan opcode src_ip sender_mac dst_ip target_mac "
            "previous_mac changed gratuitous matched_request"),
    "devices": ("Devices", "device basis interface vlan first_seen last_seen packets bytes protocols peers peers_limited queries baseline_periods baseline_bps latest_bps"),
    "links": ("Observed Links", "src_ip dst_ip src_mac dst_mac interface vlan protocol packets bytes basis"),
    "events": ("Security Alerts", "event_id timestamp source category severity title rule_id condition confirmed "
               "number interface vlan src_ip src_port dst_ip dst_port src_mac dst_mac bssid flow_id "
               "confidence threshold window evidence false_positives recommendation"),
    "incidents": ("Security Incidents", "incident_id timestamp last_timestamp title severity sources basis event_ids confirmed "
                  "interface vlan src_ip dst_ip src_mac dst_mac bssid flow_id"),
    "predictions": ("AI Predictions", "flow_id timestamp src_ip dst_ip label score is_anomaly version "
                    "explanation_method explanation expected_margin other_contributions raw_margin"),
}
UNITS = {
    **dict.fromkeys(("timestamp", "last_timestamp", "start", "end", "time_epoch", "first_seen", "last_seen"), "s UTC epoch"),
    **dict.fromkeys(("duration", "window", "active_time", "idle_time", "iat_min", "iat_max",
                     "iat_mean", "iat_std", "ttls"), "s"),
    **dict.fromkeys(("length", "capture_length", "length_min", "length_max", "length_mean", "length_std",
                     "bytes", "fwd_bytes", "bwd_bytes"), "B"),
    "baseline_bps": "bit/s", "latest_bps": "bit/s", "response_ms": "ms", "packets_per_second": "gói/s", "bytes_per_second": "B/s",
}
SOURCES = {"rule": "Quy tắc", "statistical": "Thống kê", "network_ai": "AI mạng", "wifi_ai": "AI Wi-Fi"}
MODES_NETWORK = {"network": "Mạng", "wireless": "Wi-Fi", "hybrid": "Kết hợp", "insufficient": "Thiếu dữ liệu"}


def cell(value):
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return value


def table(name, columns, rows):
    keys = columns.split()
    headers = tuple(f"{k} ({UNITS[k]})" if k in UNITS else k for k in keys)

    def entries():
        for row in rows:
            yield tuple(cell(row.get(k)) for k in keys), row.get("severity")

    return name, headers, entries()


def statistics(net):
    total = net["packets"]
    for key, label in (("protocols", "Giao thức chính"), ("layers", "Lớp giao thức")):
        for name, count in sorted(net.get(key, {}).items(), key=lambda pair: -pair[1]):
            size = net.get("layer_bytes", {}).get(name) if key == "layers" else None
            yield (label, name, count, count / total if total else None, size), None


def rankings(net):
    for group, keys in [
        (net, ("top_sources", "top_destinations", "top_devices", "top_ports", "directions",
               "direction_bytes", "tcp_errors")),
        (net.get("dns", {}), ("types", "rcodes", "top_domains", "top_clients", "top_servers", "latency_ms")),
    ]:
        for key in keys:
            for name, value in group.get(key, {}).items():
                unit = "B" if key in ("top_sources", "top_destinations", "top_devices", "direction_bytes") else "lượt"
                yield (key, name, value, unit), None


def _top(counter, limit=3):
    return ", ".join(f"{str(k)[:100]} ({n})" for k, n in Counter(counter).most_common(limit)) or "không có"


def _time(ts):
    try:
        return datetime.fromtimestamp(float(ts), timezone.utc).isoformat(timespec="milliseconds")
    except (ValueError, TypeError, OverflowError, OSError):
        return UNKNOWN


def _brief(value, limit=220):
    value = str(cell(value)) if value is not None else UNKNOWN
    return value if len(value) <= limit else value[:limit] + "…"


def _wireless(wifi):
    if not wifi or wifi.get("status") == "not_applicable":
        return []
    scope = wifi.get("scope") or {}
    lines = [
        f'Phạm vi BSSID {scope.get("bssid") or "không giới hạn"} và thiết bị '
        f'{scope.get("device") or "không giới hạn"}. Trạng thái {_brief(wifi.get("status"))}. '
        + str(wifi.get("reason") or ""),
        f'Trong {wifi.get("data_frames", 0)} khung dữ liệu có {wifi.get("protected", 0)} khung được bảo vệ. '
        f'Trên toàn bộ khung dữ liệu, đọc được {wifi.get("readable", 0)}, '
        f'không đọc được {wifi.get("unreadable", 0)}, đã giải mã {wifi.get("decrypted", 0)}. '
        f'Tỷ lệ giải mã bổ sung trên số khung được bảo vệ là {percent(wifi.get("success_rate"))}. '
        'Đọc được lớp mạng không đồng nghĩa với đọc được dữ liệu ứng dụng mã hóa.',
    ]
    if wifi.get("limited"):
        lines.append("Đã chạm giới hạn danh sách điểm truy cập, một số BSSID có thể chưa được liệt kê.")
    networks = wifi.get("networks") or []
    for row in networks[:5]:
        lines.append(
            f'{row.get("ssid") or "SSID chưa rõ"} · {row.get("bssid") or UNKNOWN}. '
            f'Bảo mật {_brief(row.get("security"))} {" / ".join(row.get("authentication") or [])}, '
            f'mã hóa {_brief(row.get("ciphers"))}, '
            f'AKM {_brief(row.get("akm"))}, PMF {_brief(row.get("pmf"))}. '
            + _brief(" ".join(row.get("recommendations") or []), 280)
        )
    if len(networks) > 5:
        lines.append(f"Liệt kê 5/{len(networks)} mạng. Xem bảng Wireless Security để đối chiếu từng BSSID.")
    return lines


def _evidence(fields):
    """Prefer human-readable observed quantities to JSON in the PDF narrative."""
    if not isinstance(fields, dict):
        return _brief(fields, 300)
    labels = {
        "transaction_id": "mã giao dịch", "domain": "tên miền", "client": "máy trạm",
        "server": "máy chủ", "query_frame": "khung truy vấn", "rcode": "mã phản hồi",
        "answers": "địa chỉ trả về", "ttls": "TTL (s)", "matched": "ghép được",
        "outside_trusted_dns": "ngoài danh sách tin cậy", "unmatched": "chưa ghép",
        "conflict": "khác phản hồi trước", "previous_mac": "MAC trước", "sender_mac": "MAC mới",
        "changes": "lần thay đổi", "gateway": "gateway", "announcements": "thông báo",
        "suspicious_replies": "phản hồi nghi vấn", "source_mac_mismatches": "MAC không khớp",
        "syn": "SYN", "synack": "SYN-ACK", "ack": "ACK hoàn tất", "reset": "RST",
        "incomplete": "chưa hoàn tất", "grace": "thời gian chờ (s)", "spike": "tăng đột biến",
        "packets": "gói", "port_count": "số cổng", "bytes": "byte", "endpoint": "đích",
        "suffix": "hậu tố", "unique_domains": "tên miền riêng biệt", "queries": "truy vấn",
        "txt": "TXT", "nx": "NXDOMAIN", "odd": "tên bất thường", "response": "phản hồi",
        "last_entropy": "entropy gần nhất", "last_length": "độ dài gần nhất",
        "label": "nhãn", "score": "điểm", "predicted_label": "nhãn", "prediction_score": "điểm",
        "sample_count": "số mẫu", "peak_window_count": "đỉnh trong cửa sổ",
    }
    parts = []
    for key, label in labels.items():
        value = fields.get(key)
        if value is None or value == []:
            continue
        if isinstance(value, bool):
            value = "có" if value else "không"
        elif isinstance(value, float):
            value = f"{value:.5g}"
        elif isinstance(value, list):
            value = ", ".join(map(str, value))
        parts.append(f"{label} {_brief(value, 84)}")
    for item in (fields.get("explanation") or [])[:3]:
        if isinstance(item, dict):
            parts.append(f'TreeSHAP {item.get("feature")} {item.get("contribution", 0):+.4g}')
    return _brief(", ".join(parts) if parts else fields, 450)


def _event_text(row):
    source = SOURCES.get(row.get("source"), row.get("source"))
    severity = PRIORITY.get(row.get("severity"), row.get("severity"))
    fields = ["src_ip", "dst_ip", "src_mac", "flow_id", "bssid"]
    context = " · ".join(str(row[k]) for k in fields if row.get(k))
    lines = [f'{source} · {row.get("rule_id") or ""} {_brief(row.get("title"), 100)}. '
             f'Ưu tiên {severity}. {_time(row.get("timestamp"))}. {context}.']
    if row.get("condition"):
        lines.append(_brief(row["condition"]))
    if row.get("threshold") is not None:
        lines.append(f'Ngưỡng {_brief(row["threshold"])} trong {row.get("window", "—")} giây.')
    if row.get("evidence"):
        lines.append("Quan sát được " + _evidence(row["evidence"]) + ".")
    if row.get("false_positives"):
        lines.append("Cũng cần xem xét " + _brief(row["false_positives"])[0].lower() + _brief(row["false_positives"])[1:])
    return " ".join(lines)


def analyze_network(job, meta, stats, events, incidents, flows):
    summary = job["summary"]
    net = summary["network"]
    dns = net.get("dns", {})
    total, size = net["packets"], net["bytes"]
    wireless = summary.get("wireless_samples", 0)
    mode = MODES_NETWORK.get(summary.get("analysis_mode"), UNKNOWN)
    counts = dict(net.get("alerts", {}))
    mirrors = counts.pop("Wi-Fi", 0)
    if meta["total_alerts"]:
        counts["Wi-Fi"] = meta["total_alerts"]
    n_events = sum(counts.values())
    ai = net.get("ai") or {}
    retained = net.get("retained") or {}
    retained_events = max(0, retained.get("events", 0) - mirrors) + meta["total_alerts"]
    layers, sizes = net.get("layers", {}), net.get("layer_bytes", {})
    facts = [
        ("Nguồn dữ liệu", f'{MODES[job["mode"]]} · {job["filename"]}'),
        ("Mã phiên", job["id"]), ("Phạm vi phân tích", mode),
        ("Thời gian nguồn", f'{_time(net.get("start"))}  –  {_time(net.get("end"))}'),
        ("Hoàn tất phân tích", date_text(job.get("finished_at"))),
    ]
    if job.get("source_sha256"):
        facts.append(("SHA-256 nguồn", job["source_sha256"]))
    metrics = [
        ("Gói tin", total), ("Dung lượng (B)", size), ("Luồng", net.get("flows", 0)),
        ("Truy vấn DNS", dns.get("queries", 0)), ("Dấu hiệu", n_events), ("Nhóm sự kiện", net.get("incidents", 0)),
        ("IP nguồn", net.get("source_ips")), ("IP đích", net.get("destination_ips")),
        ("Địa chỉ MAC", net.get("macs")), ("Gói/s", net.get("packets_per_second")),
        ("Byte/s", net.get("bytes_per_second")), ("Bit/s", net.get("bits_per_second")),
        ("Kích thước trung bình (B)", net.get("average_length")), ("Khung Wi-Fi", wireless),
    ]
    note = (
        "Mỗi gói chỉ có một giao thức chính. Một gói có thể thuộc nhiều lớp, vì vậy không cộng tỷ lệ giữa các lớp. "
        "Tốc độ dùng thời gian của bản ghi. Dấu gạch ngang biểu thị thiếu dữ liệu hoặc khoảng đo bằng không."
    )
    sections, actions = [], []
    distribution = []
    wifi_text = _wireless(net.get("wireless"))
    if wireless:
        # AWID percentages use only eligible wireless rows, never Ethernet packets.
        wifi = analyze({**job, "summary": {**summary, "samples": wireless}}, meta, stats)
        distribution = wifi["distribution"]
        wifi_text += [f'{summary.get("predicted_samples", 0)}/{wireless} khung được LightGBM AWID 2 phân loại. '
                      'Điểm mô hình chưa hiệu chuẩn. Tỷ lệ theo lớp chỉ tính trên khung đã phân loại.']
        wifi_text.extend(wifi["sections"][0][1])
        wifi_text.extend(wifi["sections"][1][1])
        actions.extend(wifi["sections"][3][1])
    else:
        wifi_text.append("Không có khung IEEE 802.11 đủ điều kiện cho AWID 2. Các gói IP được phân tích riêng.")
    sections.append(("IEEE 802.11 và phạm vi quan sát", wifi_text))
    transport = [
        f'IPv4 xuất hiện trong {layers.get("IPv4", 0)} gói và IPv6 trong {layers.get("IPv6", 0)} gói. '
        f'ARP xuất hiện trong {layers.get("ARP", 0)} gói. '
        f'Nguồn có nhiều byte nhất gồm {_top(net.get("top_sources", {}))}.',
        f'TCP có {layers.get("TCP", 0)} gói ({sizes.get("TCP", 0)} B). '
        f'UDP có {layers.get("UDP", 0)} gói ({sizes.get("UDP", 0)} B). '
        f'Cổng đích theo số gói gồm {_top(net.get("top_ports", {}))}.',
    ]
    if net.get("tcp_errors"):
        transport.append(f'Dấu hiệu TCP theo loại gồm {_top(net["tcp_errors"], 6)}. '
                         'Mất gói tại điểm thu, độ trễ và tắc nghẽn đều có thể tạo các dấu hiệu này.')
        actions.append("Đối chiếu thời gian truyền lại và cửa sổ TCP với chỉ số tải máy chủ và chất lượng đường truyền.")
    directions = net.get("direction_bytes", {})
    if any(k != "unknown" for k in directions):
        transport.append(f'Lưu lượng vào {directions.get("inbound", 0)} B, ra {directions.get("outbound", 0)} B '
                         f'và nội bộ {directions.get("internal", 0)} B theo phạm vi mạng đã cấu hình.')
    else:
        transport.append("Chưa đủ thông tin để phân biệt lưu lượng vào và ra theo phạm vi mạng.")
    if net.get("devices") or net.get("links"):
        transport.append(f'Có {net.get("devices", 0)} định danh nguồn và {net.get("links", 0)} liên kết quan sát '
                         'theo địa chỉ và giao thức. Địa chỉ nguồn không xác nhận danh tính thiết bị vật lý.')
    sections.append(("Lưu lượng IP, TCP và UDP", transport))
    flow_text = [
        f'{net.get("flows", 0)} luồng được nhận diện theo hai đầu kết nối và giao thức. '
        'Chiều thuận bắt đầu từ gói quan sát đầu tiên. Luồng một chiều có thể do giới hạn điểm thu.'
        if net.get("flows") else "Không có đủ thông tin địa chỉ, giao thức và thời gian để tạo luồng hỗ trợ."
    ]
    for flow in flows[:3]:
        flow_text.append(
            f'{flow["flow_id"]} · {flow["protocol"]} · {flow["src_ip"]} → {flow["dst_ip"]}. '
            f'{flow["fwd_packets"]} gói thuận, {flow["bwd_packets"]} gói ngược, '
            f'{flow["bytes"]} B trong {flow["duration"]:.6f} giây. Trạng thái {flow["state"]}.'
        )
    if flows:
        flow_text[0] += " Dưới đây là ví dụ từ các luồng còn lưu."
    sections.append(("Luồng kết nối hai chiều", flow_text))
    dns_text = [
        f'DNS có {dns.get("queries", 0)} truy vấn và {dns.get("responses", 0)} phản hồi. '
        f'Đã ghép {dns.get("matched", 0)} giao dịch. '
        f'Có {dns.get("unanswered", 0)} truy vấn chưa thấy phản hồi tương ứng. '
        f'mDNS được đếm riêng với {dns.get("mdns_queries", 0)} truy vấn và {dns.get("mdns_responses", 0)} phản hồi.'
    ]
    if dns.get("responses") or dns.get("queries"):
        dns_text.append(f'Mã phản hồi gồm {_top(dns.get("rcodes", {}), 6)}. '
                        f'Tỷ lệ NOERROR trên các cặp có mã là {percent(dns.get("success_rate"))}. '
                        'NOERROR không đảm bảo tên miền đáng tin cậy hoặc có bản ghi địa chỉ.')
        dns_text.append(f'Tên miền theo số lượt hỏi gồm {_top(dns.get("top_domains", {}))}. '
                        f'Máy chủ nhận truy vấn gồm {_top(dns.get("top_servers", {}))}.')
    else:
        dns_text.append("Điểm thu không ghi nhận DNS thông thường có thể phân tích. DNS mã hóa có thể không lộ truy vấn.")
    if dns.get("unanswered") or dns.get("failure"):
        actions.append("Kiểm tra nhật ký máy phân giải cùng khoảng thời gian. Xác minh kết nối hai chiều và bộ nhớ đệm DNS.")
    sections.append(("DNS và mDNS", dns_text))
    sections.append(("Phát hiện theo quy tắc và bằng chứng", [
        f'Toàn phiên có {n_events} dấu hiệu từ các bộ phát hiện. Phân bố theo nhóm gồm {_top(counts, 8)}. '
        f'Phần này trình bày {len(events)} sự kiện mạng còn lưu. '
        'Cảnh báo Wi-Fi được tính một lần theo hồ sơ rà soát.',
        *(_event_text(row) for row in events),
    ]))
    ai_text = [ai.get("message") or f'Trạng thái mô hình mạng {_brief(ai.get("status"))}.']
    if ai.get("ready"):
        ai_text.append(f'Phiên bản {ai.get("version")}. Có {net.get("predictions", 0)} dự đoán luồng. '
                       'Đóng góp TreeSHAP giải thích điểm thô của lớp được chọn. Cần kiểm tra lại bằng gói tin.')
    else:
        ai_text.append("Chưa có kết quả AI mạng có thể sử dụng. Quy tắc vẫn được áp dụng với dữ liệu đủ điều kiện.")
    sections.append(("Mô hình phát hiện trên luồng mạng", ai_text))
    sections.append(("Liên kết sự kiện và đánh giá rủi ro", [
        f'Ghi nhận {net.get("incidents", 0)} nhóm sự kiện liên quan. Liên kết dựa trên bằng chứng quan sát, '
        'không cộng điểm giữa các mô hình. Bản ghi chưa đủ để xác định thiệt hại.',
        *(f'{_brief(row.get("title"))} · {_time(row.get("timestamp"))}. '
          f'Cơ sở liên kết {_brief(row.get("basis"))}. Nguồn {_brief(row.get("sources"))}.' for row in incidents),
        *([f'Ưu tiên trong {len(events)} dấu hiệu trình bày gồm '
           f'{_top(Counter(PRIORITY.get(e.get("severity"), UNKNOWN) for e in events))}.'] if events else []),
    ]))
    actions = [row["recommendation"] for row in events if row.get("recommendation")] + actions
    if not actions:
        actions.append("Lưu mốc so sánh ở cùng điểm thu và cùng khung giờ. Kiểm tra mức mất gói trước khi đánh giá biến động.")
    sections.append(("Khuyến nghị kiểm tra và phòng thủ", list(dict.fromkeys(map(str, actions)))))
    limits = [
        f'Mẫu chi tiết còn lưu gồm {retained.get("packets", 0)}/{total} gói, '
        f'{retained.get("flows", 0)}/{net.get("flows", 0)} luồng và {retained_events}/{n_events} dấu hiệu. '
        'Số liệu tổng hợp phản ánh toàn bộ dữ liệu đã xử lý.',
        f'Có {net.get("untimed", 0)} gói thiếu thời gian và {net.get("malformed", 0)} gói lỗi. '
        f'Giới hạn tài nguyên đã loại {net.get("evicted_flows", 0)} luồng đang mở, '
        f'{dns.get("evictions", 0)} mục ghép DNS và {net.get("rule_evictions", 0)} cửa sổ quy tắc.',
        "Dữ liệu mã hóa chỉ được phân tích ở các lớp quan sát được. Không suy ra nội dung HTTPS, QUIC, DoH hoặc DoT.",
    ]
    if net.get("topology_limited"):
        limits.append("Đã chạm giới hạn lưu sơ đồ mạng. Bảng thiết bị và liên kết chỉ bao gồm các mục đã ghi nhận.")
    if net.get("cardinality_limited") or dns.get("cardinality_limited"):
        limits.append("Đã chạm giới hạn số khóa thống kê. Số địa chỉ và bảng xếp hạng có thể thiếu đối tượng.")
    sections.append(("Giới hạn dữ liệu", limits))
    conclusion = (
        "Cần xác minh các dấu hiệu bằng nhật ký độc lập và thời gian nguồn trước khi kết luận có xâm nhập."
        if n_events or meta.get("total_alerts") else
        "Không ghi nhận cảnh báo trong phạm vi xử lý. Kết quả chưa loại trừ bất thường ngoài thời gian hoặc phạm vi thu."
    )
    sections.append(("Kết luận", [conclusion]))
    return dict(network=net, facts=facts, metrics=metrics, distribution=distribution, sections=sections,
                note=note, timeline=None, actions=sections[-3][1])
