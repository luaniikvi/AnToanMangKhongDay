"""Readable presentation of persisted job facts; no inference or guessed values."""
from datetime import datetime

from .path_safety import safe_name


def report_identity(record):
    stamp = datetime.fromisoformat(record["created_at"]).astimezone()
    ssid = record.get("ssid") or (record.get("metadata") or {}).get("ssid")
    metadata = record.get("metadata") or {}
    if metadata.get("layout") == "ai_summary":
        kind, label = ("TomTatMang", "Tóm tắt mạng") if metadata.get("network_only") else ("TomTatAI", "Tóm tắt AI")
        if metadata.get("redact_network"):
            ssid = None
    elif metadata.get("layout") == "analysis":
        kind, label = "AWID75", "CSV phân tích lại · 75 đặc trưng AWID 2"
    elif record["format"] == "pdf" and metadata.get("analysis_version") == 3:
        kind, label = "PhanTichMang", "Phân tích an toàn mạng"
    elif record["format"] == "pdf" and metadata.get("analysis_version"):
        kind, label = "PhanTichWiFi", "Phân tích an toàn Wi-Fi"
    elif record["format"] == "pdf":
        kind, label = "TongHopCanhBao", "Tổng hợp cảnh báo"
    elif (record.get("metadata") or {}).get("layout") == "summary":
        kind, label = "TomTatKetQua", "Tóm tắt kết quả"
    elif record["scope"] == "threat_events":
        kind, label = "CanhBaoChiTiet", "Cảnh báo chi tiết"
    else:
        kind, label = "ChiTietKyThuat", "Chi tiết kỹ thuật"
    prefix = safe_name(ssid or ("Sentinel" if metadata.get("analysis_version") == 3 else "KhongXacDinh"))
    if metadata.get("redact_network"):
        prefix, ssid = "WiFiSentinel", "Đã ẩn"
    if len(prefix.encode("utf-8")) > 128:
        prefix = "NhieuMang"
    filename = f"{prefix}_{kind}_{stamp:%Y-%m-%d_%H-%M-%S}.{record['format']}"
    return dict(filename=filename, report_content=label, ssid=ssid or "Không xác định",
                created_date=stamp.strftime("%d/%m/%Y"), created_time=stamp.strftime("%H:%M:%S"))


AUTO_NOTE = "Policy-generated triage; not a confirmed attack."
UNKNOWN = "Không xác định"
LABELS = {"normal": "Bình thường", "flooding": "Flooding", "impersonation": "Giả mạo", "injection": "Chèn gói"}
MODES = {"live": "Thu trực tiếp", "replay": "Phát lại bản ghi", "offline": "Phân tích tệp"}
PRIORITY = {"low": "Thấp", "medium": "Trung bình", "high": "Cao"}
STATES = {"open": "Chưa xử lý", "investigating": "Đang xem xét", "resolved": "Đã xử lý",
          "predicted": "Đã phân loại", "low_confidence": "Điểm thấp", "insufficient_data": "Thiếu dữ liệu"}
COLORS = {"normal": "#239563", "flooding": "#E3B32B", "impersonation": "#D64D60", "injection": "#EC802F"}


def date_text(value):
    if not value:
        return UNKNOWN
    return datetime.fromisoformat(value).astimezone().strftime("%d/%m/%Y %H:%M:%S %z")


def percent(value):
    if value is None:
        return "—"
    if .99995 < value < 1:
        return ">99,99%"
    if 0 < value < .00005:
        return "<0,01%"
    return f"{value:.2%}".replace(".", ",")


def analyze(job, meta, stats):
    """Use full-session counts independently of the retained sample and alert subsets."""
    from .defense import GUIDANCE

    summary = job["summary"]
    counts = summary.get("class_counts") or {}
    total = summary.get("samples")
    complete = all(isinstance(counts.get(k), int) for k in LABELS)
    classified = summary.get("predicted_samples", sum(counts.values()) if complete else None)
    consistent = complete and sum(counts[k] for k in LABELS) == classified
    abnormal = classified - counts["normal"] if consistent else None
    scores = stats["scores"]
    info = summary.get("network_observation") or {}
    addresses = stats["addresses"]
    original = stats.get("original", {})
    bssid = summary.get("network_scope_bssid") or info.get("bssid") or original.get("bssid")
    if not bssid:
        bssid = ", ".join(addresses[:6]) + (" …" if len(addresses) > 6 else "")
    channel = (summary.get("capture_start_diagnostics") or {}).get("current_channel") or original.get("channel")
    channels = stats.get("channels", [])
    medium = "dòng CSV" if job["kind"] == "csv" else "khung 802.11"
    capture = summary.get("capture_evidence") or {}
    source = job["filename"]
    facts = [
        ("Nguồn dữ liệu", f'{MODES.get(job["mode"], job["mode"])} · {source}'),
        ("Tên Wi-Fi (SSID)", meta.get("ssid") or UNKNOWN),
        ("BSSID", bssid or UNKNOWN),
        ("Kênh quan sát", ", ".join(map(str, channels)) if channels else
         f"{channel} (thiết bị lúc bắt đầu)" if channel else UNKNOWN),
        ("Bắt đầu thu", date_text(summary.get("capture_started_at") or original.get("started"))),
        ("Phiên xử lý", date_text(job.get("started_at") or job["created_at"]) + "  –  " + date_text(job.get("finished_at"))),
    ]
    if capture.get("captured_packets") is not None:
        facts.append(("Gói tin đã thu", capture["captured_packets"]))
    if stats.get("source_start"):
        facts.append(("Thời gian khung còn lưu", stats["source_start"] + "  –  " + stats["source_end"]))
    def ratio(n):
        return n / classified if consistent and classified and n is not None else None

    distribution = [(k, counts.get(k), ratio(counts.get(k)), scores.get(k, {}).get("score"),
                     scores.get(k, {}).get("n", 0)) for k in LABELS]
    metrics = [(f"Tổng {medium} phân tích", total), ("Đã phân loại", classified),
               ("Chưa đủ dữ liệu", summary.get("insufficient_samples")),
               ("Dự đoán điểm thấp", summary.get("low_confidence_samples")),
               ("Mẫu bất thường", abnormal), ("Tỷ lệ bất thường", percent(ratio(abnormal))),
               ("Chi tiết còn lưu", job["retained_rows"]), ("Cảnh báo hợp lệ", meta["total_alerts"])]
    technical, findings, actions = [], [], []
    if job["kind"] == "csv":
        technical.append("Mỗi mẫu là một dòng đặc trưng. Số dòng và thời gian xử lý không thể hiện tốc độ truyền gói trên kênh Wi-Fi.")
    elif job["mode"] != "live":
        technical.append("Phân bố phản ánh lưu lượng trong bản ghi. Thời gian xử lý tệp không đại diện cho thời gian thu hoặc tình trạng mạng hiện tại.")
    elif channel:
        technical.append(f"Thiết bị bắt đầu trên kênh {channel}. Kết quả không đại diện cho lưu lượng ngoài phạm vi thu.")
    if len(addresses) > 1:
        technical.append("Dữ liệu chứa nhiều BSSID. Phân bố toàn phiên không thể quy cho riêng một điểm truy cập.")
    retained = job["retained_rows"]
    if retained:
        coverage = sum(r["coverage"] * r["rows"] for r in scores.values()) / retained
        technical.append(f"Trên {retained} mẫu còn lưu, tỷ lệ đặc trưng có dữ liệu trung bình là {percent(coverage)}. "
                         "Một số trường chỉ xuất hiện ở những loại khung nhất định.")
    if total and retained < total:
        technical.append(f"Chỉ còn {retained}/{total} mẫu chi tiết. Số lượng theo lớp lấy từ toàn phiên, điểm trung bình chỉ tính trên mẫu còn điểm.")
    dropped = (capture.get("queue") or {}).get("dropped_packets")
    if dropped:
        captured = capture.get("captured_packets")
        loss = f" ({percent(dropped/captured)} số gói đã thu)" if captured else ""
        technical.append(f"Hàng đợi đã loại {dropped} gói{loss}. Phân bố có thể thiếu các khoảng lưu lượng cao.")
        actions.append("Kiểm tra năng lực xử lý và tỷ lệ mất gói trước khi so sánh các phiên thu.")
    low, missing = summary.get("low_confidence_samples"), summary.get("insufficient_samples")
    if low or missing:
        if low:
            technical.append(f"{low} dự đoán dưới ngưỡng điểm vẫn được tính trong phân bố theo lớp.")
        if missing:
            technical.append(f"{missing} mẫu không đủ dữ liệu bị loại khỏi mẫu số của các tỷ lệ theo lớp.")
        actions.append("Đối chiếu độ đầy đủ của trường dữ liệu và xác minh riêng các mẫu thiếu thông tin hoặc có điểm thấp.")
    if not technical:
        technical.append("Không đủ thông tin vô tuyến để đánh giá kênh thu hoặc chất lượng tín hiệu.")
    active = sorted((k for k in LABELS if k != "normal" and counts.get(k)), key=counts.get, reverse=True)
    for key in active:
        idx = list(LABELS).index(key)
        guide = GUIDANCE[idx]
        detail = scores.get(key, {})
        score = (f'Điểm trung bình {percent(detail["score"])} trên {detail["n"]} mẫu còn điểm.'
                 if detail.get("n") else "Không còn điểm từng mẫu để đánh giá độ tin cậy.")
        peak = stats.get("peaks", {}).get(key)
        frequency = ""
        if peak:
            time, count, seconds = peak
            frequency = (f" Trong dữ liệu còn lưu, nhãn này xuất hiện ở {seconds} giây khác nhau. "
                         f"Đỉnh {count} mẫu trong một giây tại {time}.")
        findings.append(f'{LABELS[key]} · {counts[key]} mẫu ({percent(ratio(counts[key]))}). '
                        f'{score}{frequency} {guide["summary"]} {guide["false_positive"]}')
        actions.append(f'{LABELS[key]} · ' + ". ".join(guide["actions"][:2]) + ".")
    explained = summary.get("explanations") or []
    if explained:
        findings.append(
            "TreeSHAP phân rã điểm thô của lớp được chọn. Dấu dương làm tăng điểm so với mốc kỳ vọng, "
            "dấu âm làm giảm điểm. Đóng góp không chứng minh nguyên nhân của một sự cố."
        )
        for row in explained[:3]:
            ranked = ", ".join(
                f'{entry["awid_field"]} {entry["contribution"]:+.4g}'
                for entry in row["features"][:3]
            )
            findings.append(
                f'Dòng/khung {row["source_row"]} · {LABELS.get(row["predicted_label"], UNKNOWN)} '
                f'({percent(row["prediction_score"])}). Đặc trưng đóng góp lớn nhất gồm {ranked}.'
            )
    if classified == 0 and consistent:
        conclusion = "Không có mẫu đủ điều kiện phân loại. Chưa thể đánh giá mức độ bất thường của phiên."
        actions.append("Kiểm tra tính tương thích của dữ liệu đầu vào với các đặc trưng của mô hình.")
    elif not consistent or not classified:
        conclusion = "Chưa đủ thống kê nhất quán để xác định tỷ lệ bất thường của phiên."
        actions.append("Kiểm tra nguồn dữ liệu và bổ sung các mẫu có thể phân loại trước khi đánh giá rủi ro.")
    elif abnormal:
        conclusion = (f"{abnormal}/{classified} mẫu được gán nhãn bất thường ({percent(ratio(abnormal))}). "
                      f"Nhóm cần đối chiếu đầu tiên theo số mẫu là {LABELS[active[0]]}. Chưa xác minh được hành vi tấn công.")
    else:
        conclusion = f"Cả {classified} mẫu được phân loại đều mang nhãn bình thường. Kết quả chỉ có giá trị trong phạm vi quan sát."
        actions.append("Lưu phân bố này để so sánh với các phiên cùng khung giờ và kênh. Rà soát định kỳ cấu hình bảo vệ khung quản lý và bản cập nhật điểm truy cập.")
    if not findings:
        findings.append("Không có phân bố lớp đủ tin cậy để so sánh các nhóm dự đoán." if not classified or not consistent else
                        "Không có dự đoán Flooding, giả mạo hoặc chèn gói trong phần đã phân loại. Các mẫu bị bỏ sót vẫn có thể chứa bất thường.")
    if meta["total_alerts"] and not active:
        findings.append("Cần đối chiếu lại các cảnh báo với thống kê phân loại của phiên.")
    unresolved = [r for r in stats["priorities"] if r["status"] != "resolved"]
    pending = sum(r["n"] for r in unresolved)
    if pending:
        priority = next(level for level in ("high", "medium", "low") if any(r["severity"] == level for r in unresolved))
        assessment = (f"{pending}/{meta['total_alerts']} cảnh báo chưa khép lại. Mức ưu tiên cao nhất là {PRIORITY[priority].lower()}. "
                      "Mức ưu tiên phản ánh nhu cầu rà soát, chưa xác định thiệt hại.")
        actions.insert(0, f"Đối chiếu {pending} cảnh báo còn mở với nhật ký điểm truy cập và tình trạng kết nối cùng thời điểm.")
    elif meta["total_alerts"]:
        assessment = f"Cả {meta['total_alerts']} cảnh báo đã được xử lý. Trạng thái xử lý không xác nhận nguyên nhân sự kiện."
    elif abnormal:
        assessment = "Có nhãn bất thường nhưng không có cảnh báo hợp lệ. Không thể suy ra số cuộc tấn công từ số mẫu hoặc xác định mức ảnh hưởng."
    else:
        assessment = "Không có cảnh báo hợp lệ. Chưa có căn cứ định lượng rủi ro ngoài phạm vi dữ liệu được phân tích."
    if job["mode"] != "live":
        conclusion += " Cần đối chiếu với quan sát hiện tại trước khi áp dụng cho mạng đang vận hành."
    sections = [("Phân tích kỹ thuật", technical), ("Phân tích kết quả AI", findings),
                ("Đánh giá hệ thống", [assessment]), ("Đề xuất và khuyến nghị", actions), ("Kết luận", [conclusion])]
    return dict(facts=facts, metrics=metrics, distribution=distribution, sections=sections, timeline=stats.get("timeline"),
                note="Tỷ lệ theo lớp tính trên mẫu đã phân loại. Điểm LightGBM chưa hiệu chuẩn, không phải xác suất xảy ra tấn công.")


def summary_rows(report):
    name = "Thông tin phiên" if report.get("title") else "Thông tin giám sát"
    for group, rows in [(name, report["facts"]), ("Tổng quan kết quả", report["metrics"])]:
        for name, value in rows:
            yield (group, name, value if value is not None else UNKNOWN, None, None, None), None
    for key, count, share, score, n in report["distribution"]:
        yield ("Phân bố AI", LABELS[key], count, share, score, n), key
    yield ("Phương pháp", "Diễn giải", report["note"], None, None, None), None
    for section, lines in report["sections"]:
        for i, line in enumerate(lines, 1):
            yield (section, i, line, None, None, None), None
