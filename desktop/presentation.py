"""Plain-language desktop views of existing results; never infer ground truth."""

import math
from dataclasses import dataclass

from backend.app.config import MODEL_FEATURE_COUNT

CLASSES = {"normal": "Bình thường", "flooding": "Flooding", "impersonation": "Giả mạo", "injection": "Chèn gói"}
PLAIN_LABELS = {
    "normal": "Bình thường",
    "flooding": "Gửi gói dồn dập",
    "impersonation": "Giả mạo danh tính",
    "injection": "Chèn gói tin",
}

SIGNS = {
    "flooding": "Gửi quá nhiều gói tin liên tiếp có thể làm mạng chậm hoặc mất kết nối.",
    "impersonation": "Một thiết bị có thể đang dùng thông tin nhận dạng của thiết bị khác.",
    "injection": "AI nghi ngờ có gói tin được đưa vào mạng hoặc phát lại trái phép.",
}


def comparison_label(record):
    predicted, expected = record.get("class_id"), record.get("expected_class_id")
    if predicted is None or expected is None:
        return "—"
    if predicted == expected:
        return "Đúng"
    if predicted == 0:
        return "Bỏ sót"
    return "Báo nhầm" if expected == 0 else "Nhầm nhóm"


def sample_summary(record):
    """Describe the stored prediction and any label disagreement separately."""
    key = record.get("predicted_label")
    if not key:
        return "AI chưa thể phân loại dòng này vì thiếu dữ liệu."
    expected = record.get("expected_class_id")
    choice = PLAIN_LABELS[key].lower()
    if expected is None:
        return f"AI chọn nhóm {choice}. File không có nhãn gốc để kiểm tra AI đúng hay sai."
    truth = PLAIN_LABELS[tuple(CLASSES)[expected]].lower()
    comparison = comparison_label(record)
    if comparison == "Đúng":
        return f"AI và nhãn gốc cùng xếp dòng này vào nhóm {choice}."
    if comparison == "Bỏ sót":
        return f"AI đã bỏ sót dòng này. File ghi nhận {truth}, nhưng AI xếp dòng này là bình thường."
    if comparison == "Báo nhầm":
        return f"AI đã báo nhầm so với nhãn gốc. File ghi bình thường, nhưng AI dự đoán {choice}."
    return f"AI đã nhầm nhóm. File ghi nhận {truth}, nhưng AI dự đoán {choice}."


CLASS_FULL = {
    "normal": "Bình thường",
    "flooding": "Gửi gói dồn dập (Flooding)",
    "impersonation": "Giả mạo danh tính (Impersonation)",
    "injection": "Chèn gói tin (Packet Injection)",
}
CLASS_DESCRIPTIONS = {
    "impersonation": "Giả mạo định danh của trạm Wi-Fi (STA) hoặc điểm truy cập (AP), chẳng hạn địa chỉ MAC/BSSID, để đóng vai thực thể hợp lệ.",
    "injection": "Chèn các frame IEEE 802.11 được chế tạo hoặc phát lại vào kênh truyền nhằm can thiệp quá trình trao đổi dữ liệu.",
}
STATUSES = {
    "queued": "Đang chờ",
    "running": "Đang phân tích",
    "complete": "Hoàn tất",
    "failed": "Không hoàn tất",
    "cancelled": "Đã hủy",
    "ok": "Đã phân loại",
    "predicted": "Đã phân loại",
    "low_confidence": "Điểm thấp",
    "insufficient_data": "Không đủ dữ liệu",
    "open": "Chưa xử lý",
    "investigating": "Đang xem xét",
    "resolved": "Đã xử lý",
    "valid": "Hợp lệ",
    "provisional": "Tạm thời",
    "invalidated": "Đã mất hiệu lực",
    "idle": "Chưa hoạt động",
    "starting": "Đang khởi động",
    "stopping": "Đang dừng",
    "ready": "Sẵn sàng",
    "building": "Đang tạo",
}
MODES = {"offline": "Tệp (Offline)", "replay": "Phát lại (Replay)", "live": "Trực tiếp (Live)"}


def number(value):
    return "—" if value is None else f"{int(value):,}".replace(",", ".")


def coverage(value):
    return "Chưa xác định" if value is None else f"{value:.2%}".replace(".", ",")


def preview_text(item, capture):
    """Keep file-wide counts separate from observations in the checked rows."""
    unit = "gói" if capture else "dòng"

    def count(name):
        return number(item[name]) if item.get(name) is not None else "Chưa xác định"

    lines = []
    if item.get("format"):
        lines.append(item["format"])
    if not item.get("can_start") and item.get("reason"):
        lines.append(item["reason"])
    if "checked_rows" in item:
        structure = f"Tổng số {unit}  {count('total_rows')}"
        if not capture:
            structure += f"    Số cột  {count('column_count')}"
        labels = {True: "Có nhãn gốc", False: "Không có nhãn gốc"}.get(item.get("has_labels"), "Nhãn chưa xác định")
        lines.append(f"{structure}    {labels}")
        if item.get("checked_rows") is not None:
            checked = f"Đã kiểm tra {count('checked_rows')} {unit}"
            lines.append(checked + (" trong toàn file." if item.get("complete_scan") else ". Độ phủ và số mẫu thiếu chỉ ước tính cho toàn file."))
        if item.get("mapped_count") is not None and (item["mapped_count"] or not capture):
            lines.append(f"Ánh xạ {count('mapped_count')}/{MODEL_FEATURE_COUNT} đặc trưng    "
                         f"Thiếu {count('missing_count')} trường")
        if item.get("checked_samples"):
            lines.append(f"Trong {count('checked_samples')} mẫu Wi-Fi, {coverage(item.get('coverage'))} ô có giá trị.")
            lines.append(f"Thiếu dữ liệu  {count('insufficient_samples')} mẫu    "
                         f"Chỉ có 1/{MODEL_FEATURE_COUNT}  {count('single_value_samples')} mẫu")
        elif not capture and item.get("checked_rows") is None:
            lines.append("Độ phủ và số mẫu thiếu dữ liệu chưa xác định.")
    if item.get("can_start") and item.get("reason"):
        lines.append(item["reason"])
    return "\n".join(lines)


def cell(column, value):
    if value is None:
        return "—"
    if column in ("predicted_label", "category"):
        return CLASSES.get(value, value)
    if column == "title":
        for key in ("flooding", "impersonation", "injection"):
            if value == key.title() + " prediction cluster":
                return CLASSES[key]
    if column in ("status", "evidence_status"):
        return STATUSES.get(value, value)
    if column == "mode":
        return MODES.get(value, value)
    if column in ("prediction_score", "score") and isinstance(value, (float, int)):
        return f"{value:.3f}"
    if column == "severity":
        return {"low": "Thấp", "medium": "Trung bình", "high": "Cao"}.get(value, value)
    if column == "scope":
        return {"retained_detections": "Chi tiết dự đoán", "threat_events": "Sự kiện cần xem xét"}.get(
            value, value
        )
    if column in ("summary.samples", "samples", "sample_count", "source_row") and isinstance(value, int):
        return number(value)
    return str(value)


def friendly_error(code):
    return {
        "csv_schema": "Chọn CSV AWID 2, CSV kỹ thuật Wi-Fi tương thích hoặc CSV dữ liệu phân tích. CSV báo cáo không dùng làm đầu vào AI.",
        "unknown_label": "Không đọc được nhãn gốc trong CSV. Hãy kiểm tra cột class.",
        "invalid_csv": "Không đọc được bảng dữ liệu. Hãy lưu CSV theo dạng UTF-8 và kiểm tra các cột.",
        "not_80211": "Khung không đủ điều kiện phân tích Wi-Fi. Chọn Tự nhận diện cho capture Ethernet/IP hoặc hỗn hợp.",
        "wrong_link_type": "Kiểu liên kết không tương thích với chế độ đã chọn. Kiểm tra kiểu đóng gói trong Wireshark.",
        "malformed_frame": "File có frame lỗi. Chưa thể xác nhận kết quả phân tích của toàn bộ file.",
        "truncated_frames": "Một số frame bị cắt ngắn khi thu. Hãy dùng capture giữ đủ dữ liệu của frame.",
        "empty_capture": "File không có gói tin để phân tích.",
        "empty_input": "File đang trống. Hãy chọn file có dữ liệu.",
        "csv_width": "Một dòng không đúng số cột. Hãy kiểm tra dấu phân cách và các trường ở dòng báo lỗi.",
        "incompatible_values": "File chứa giá trị không đọc được. Hãy kiểm tra cấu trúc và nội dung file.",
        "tool_timeout": "Đọc capture vượt thời gian cho phép. Hãy thử file nhỏ hơn hoặc kiểm tra TShark.",
        "missing_tshark": "Chưa tìm thấy TShark để đọc file capture.",
        "cancelled": "Bạn đã hủy phân tích. Kết quả tạm không được dùng làm kết luận.",
        "terminal_persistence_failed": "Chưa lưu được kết quả hoàn tất. Không coi kết quả tạm là kết quả đã xác nhận.",
    }.get(code)


@dataclass(frozen=True)
class AnalysisPresentation:
    phase: str
    heading: str
    message: str
    guidance: str
    tone: str = "accent"
    source: str = ""
    progress: float | None = None
    metrics: tuple = (None, None, None, None)
    notices: tuple = ()
    can_report: bool = False
    action: str = ""
    comparison: str | None = None
    predicted_class: int | None = None
    label_check: str = ""


def _label_check(evaluation, has_flags, samples):
    """Compare only rows with both a file label and a prediction."""
    matrix = evaluation.get("confusion_matrix_true_rows_predicted_columns")
    evaluated = evaluation.get("evaluated_rows")
    if not matrix or not evaluated:
        return "", None, ""
    correct = sum(row[i] for i, row in enumerate(matrix))
    missed = sum(row[0] for row in matrix[1:])
    false_alarms = sum(matrix[0][1:])
    confused = evaluated - correct - missed - false_alarms
    percent = f"{100 * correct / evaluated:.2f}".rstrip("0").rstrip(".").replace(".", ",")
    if 0 < correct < evaluated and percent in ("0", "100"):
        percent = "< 0,01" if percent == "0" else "> 99,99"
    details = ["Đánh giá kết quả dự đoán", f"Tổng số mẫu: {number(samples)}"]
    if evaluated != samples:
        details.append(f"Số mẫu đủ điều kiện đánh giá: {number(evaluated)}")
    details.extend(
        [
            f"Dự đoán đúng: {number(correct)}",
            f"Dự đoán sai: {number(evaluated - correct)}",
            f"Độ chính xác trên file này: {percent}%",
        ]
    )
    missed_heading = ""
    if missed:
        by_group = {key: row[0] for key, row in zip(tuple(CLASSES)[1:], matrix[1:]) if row[0]}
        if not has_flags:
            kind = CLASS_FULL[next(iter(by_group))] if len(by_group) == 1 else "nhiều nhóm tấn công"
            missed_heading = f"AI bỏ sót {number(missed)} dòng · {kind}"
        if has_flags or len(by_group) > 1:
            groups = ", ".join(f"{number(n)} dòng {key.title()}" for key, n in by_group.items())
            details.append(f"AI bỏ sót {groups} vì xếp vào nhóm bình thường.")
    if false_alarms:
        details.append(f"AI báo nhầm {number(false_alarms)} dòng bình thường là bất thường.")
    if confused:
        details.append(f"AI nhầm loại tấn công ở {number(confused)} dòng.")
    comparison = "fn" if missed else "wrong" if correct != evaluated else None
    return "\n".join(details), comparison, missed_heading


def present_analysis(job):
    if not job:
        return AnalysisPresentation(
            "Sẵn sàng",
            "Bắt đầu với một file của bạn",
            "Chọn file CSV, PCAP hoặc PCAPNG, sau đó bấm Bắt đầu phân tích.",
            "Kết quả tóm tắt và hướng dẫn bước tiếp theo sẽ xuất hiện ở đây.",
        )
    status = job.get("status", "queued")
    summary = job.get("summary") or {}
    progress = job.get("progress") or {}
    samples = summary.get("samples", progress.get("processed_samples"))
    source = f"{MODES.get(job.get('mode'), 'Nguồn chưa xác định')}  ·  {job.get('filename', '')}"
    fraction = progress.get("fraction")
    fraction = (
        min(100.0, max(0.0, fraction * 100))
        if isinstance(fraction, (int, float)) and math.isfinite(fraction)
        else None
    )
    durable = (
        status == "complete"
        and not job.get("results_provisional", False)
        and job.get("terminal_status_durable", True)
    )
    if not durable:
        if status in ("failed", "cancelled") or (status == "complete" and not durable):
            code = (job.get("error") or {}).get(
                "code", "terminal_persistence_failed" if status == "complete" else status
            )
            message = (
                (job.get("kind") == "csv" and (job.get("error") or {}).get("message"))
                or friendly_error(code)
                or "Phân tích chưa hoàn tất. Mở Thông tin kỹ thuật để xem nguyên nhân chi tiết."
            )
            return AnalysisPresentation(
                STATUSES.get(status, status),
                "Đã hủy phân tích" if status == "cancelled" else "Chưa có kết quả hoàn tất",
                message,
                "Chọn file khác hoặc kiểm tra nguyên nhân rồi phân tích lại.",
                "warn" if status == "cancelled" else "bad",
                source,
                fraction,
                (samples, None, None, None),
                ("Các kết quả tạm không được dùng để kết luận về toàn bộ file.",),
            )
        return AnalysisPresentation(
            STATUSES.get(status, "Đang xử lý"),
            "Đang chờ đến lượt" if status == "queued" else "Đang phân tích file…",
            "Ứng dụng đang xử lý dữ liệu trên máy. Bạn có thể hủy tác vụ nếu cần.",
            "Kết quả đang xử lý là tạm thời. Hãy chờ thông báo Hoàn tất.",
            "accent",
            source,
            fraction,
            (progress.get("processed_samples", samples), None, None, None),
        )
    if summary.get("analysis_mode") == "network":
        net = summary.get("network") or {}
        dns = net.get("dns") or {}
        return AnalysisPresentation(
            "Hoàn tất", "Đã phân tích lưu lượng mạng",
            f"{number(net.get('packets'))} gói / {number(net.get('flows'))} luồng / {number(dns.get('queries'))} truy vấn DNS.",
            "Mở Lưu lượng mạng để xem địa chỉ, giao thức, bằng chứng và cảnh báo.",
            source=source, can_report=True,
        )
    counts = summary.get("class_counts") or {}
    normal = counts.get("normal")
    insufficient = summary.get("insufficient_samples")
    uncertain = summary.get("low_confidence_samples")
    single_value = (summary.get("input_information") or {}).get("single_value_samples")
    unit = "khung" if summary.get("input_kind", job.get("kind")) in ("pcap", "pcapng") else "dòng"
    if not all(counts.get(key) is not None for key in CLASSES):
        return AnalysisPresentation(
            "Hoàn tất", "Thiếu thống kê phân bố dự đoán",
            "Phiên này không lưu đủ số đếm của bốn lớp. Có thể tra những mẫu còn lưu.",
            "Mở chi tiết từng mẫu để kiểm tra.", tone="warn", source=source, can_report=True,
            metrics=(samples, normal, None, insufficient), action=f"Xem từng {unit}",
        )
    groups = [key for key in SIGNS if counts[key]]
    suspicious = sum(counts[key] for key in groups)
    predicted = summary.get("predicted_samples", normal + suspicious)
    wifi_samples = summary.get("wireless_samples", samples)
    notices = []
    if single_value:
        notices.append(
            f"Có {number(single_value)} {unit} chỉ đọc được một thông tin. Hãy kiểm tra file đầu vào."
        )
    if uncertain:
        notices.append(f"{number(uncertain)} {unit} có điểm thấp, cần kiểm tra thêm.")
    if insufficient:
        notices.append(f"AI chưa thể phân loại {number(insufficient)} {unit} do thiếu dữ liệu.")
    retention = job.get("retention") or {}
    omitted = retention.get("omitted_rows")
    if omitted is None and wifi_samples is not None and summary.get("retained_detections") is not None:
        omitted = max(0, wifi_samples - summary["retained_detections"])
    if omitted:
        notices.append(f"Tóm tắt tính cả phiên. Có {number(omitted)} {unit} không còn lưu chi tiết.")
    capture = (summary.get("compatibility") or {}).get("capture") or {}
    if 105 in capture.get("link_types", []):
        notices.append("Bản ghi không kèm thông tin đo sóng Wi-Fi; kết quả phân tích có giới hạn.")
    check, comparison, missed_heading = _label_check(summary.get("metrics") or {}, bool(suspicious), samples)
    action, predicted_class = f"Xem từng {unit}", None
    if not predicted:
        heading, tone = "Chưa đủ dữ liệu để nhận định", "warn"
        message = f"Đã đọc {number(wifi_samples)} {unit} Wi-Fi. AI chưa thể kết luận có dấu hiệu bất thường hay không."
        guidance = "Kiểm tra cấu trúc CSV hoặc chọn bản ghi Wi-Fi đầy đủ hơn."
    elif suspicious:
        tone = "warn"
        amount = f"{number(suspicious)}/{number(predicted)} {unit} đã phân loại"
        if len(groups) == 1:
            key = groups[0]
            heading = f"AI chọn nhóm {PLAIN_LABELS[key].lower()} ({key.title()})"
            message = f"AI đánh dấu {amount}."
            action = f"Xem các {unit} thuộc nhóm {key.title()}"
            predicted_class = tuple(CLASSES).index(key)
        else:
            heading = f"AI đánh dấu {amount}"
            message = "\n".join(f"•  {number(counts[key])} {unit} · {CLASS_FULL[key]}" for key in groups)
        guidance = f"Nhấp đúp một {unit} để xem giải thích của AI."
    elif missed_heading:
        heading, tone = missed_heading, "warn"
        message = f"AI xếp {number(normal)}/{number(predicted)} dòng đã phân loại vào nhóm bình thường."
        guidance = "Mở các dòng bị bỏ sót để xem nhãn gốc và dự đoán của AI."
    elif single_value:
        heading, tone = "Thông tin đầu vào còn hạn chế", "warn"
        message = f"AI xếp {number(normal)} {unit} vào nhóm bình thường, nhưng dữ liệu quá ít để kết luận."
        guidance = "Kiểm tra file nguồn và đọc lưu ý bên dưới trước khi sử dụng kết quả."
    elif uncertain or insufficient:
        heading, tone = "Chưa thấy bất thường · Cần kiểm tra chất lượng dữ liệu", "warn"
        message = f"AI xếp {number(normal)}/{number(predicted)} {unit} đã phân loại vào nhóm bình thường."
        guidance = "Xem cột Chất lượng để tìm các kết quả cần kiểm tra."
    else:
        heading, tone = "AI chưa thấy dấu hiệu bất thường", "good"
        message = f"AI xếp {number(normal)}/{number(predicted)} {unit} đã phân loại vào nhóm bình thường."
        guidance = "Bạn có thể xem chi tiết hoặc tạo báo cáo."
    if comparison:
        predicted_class = None
        action = "Xem dòng bị bỏ sót" if comparison == "fn" else "Xem dòng dự đoán sai"
        if not missed_heading:
            guidance = "Nhấp đúp một dòng để so dự đoán của AI với đáp án."
    if predicted:
        notices.append(
            "Đây là dự đoán của AI, chưa phải xác nhận tấn công."
            if suspicious
            else "Kết quả chỉ áp dụng cho dữ liệu đã đọc, chưa đủ để kết luận mạng an toàn."
        )
    return AnalysisPresentation(
        "Hoàn tất",
        heading,
        message,
        guidance,
        tone,
        source,
        100.0,
        (samples, normal, suspicious, insufficient),
        tuple(notices),
        True,
        action,
        comparison,
        predicted_class,
        check,
    )
