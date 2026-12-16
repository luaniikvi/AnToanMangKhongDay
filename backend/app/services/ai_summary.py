"""Presentation reports include a small, explicit set of session facts only."""

from pathlib import Path

from file_manager import MODEL_PATH

from .errors import ServiceError
from .report_summary import LABELS, date_text, percent


SOURCES = {"offline": "Tệp (Offline)", "replay": "Phát lại (Replay)", "live": "Trực tiếp (Live)"}
MODES = {"network": "TCP/IP", "wireless": "Wi-Fi", "hybrid": "Wi-Fi và TCP/IP",
         "insufficient": "Không đủ dữ liệu"}


def _example(job, example):
    row = example["detection"]
    if row["job_id"] != job["id"] or row["model_checksum"] != job["summary"].get("model_checksum") or (
        row["feature_schema_checksum"] != job["summary"].get("feature_schema_checksum")
    ):
        raise ServiceError("report_example", "Ví dụ không khớp với phiên và mô hình đã chọn.", 409)
    label = row["predicted_label"]
    data = example["explanation"]
    block = data["classes"][label]
    pairs = zip(data["features"], block["contributions"], strict=True)
    ranked = sorted(((item["field"], value) for item, value in pairs if value), key=lambda pair: -abs(pair[1]))
    lines = [
        f'Dòng/khung {row["source_row"]} · {LABELS[label]} · Điểm phân loại {percent(row["prediction_score"])}.',
        f'Giá trị nền {block["base"]:.6g} · Điểm thô {block["raw"]:.6g}. '
        'Các đóng góp nổi bật làm tăng (+) hoặc giảm (−) điểm thô của lớp dự đoán.',
    ]
    lines.extend(f"{name}   {value:+.6g}" for name, value in ranked[:3])
    lines.append("Đóng góp TreeSHAP mô tả cách mô hình tính điểm, không chứng minh nguyên nhân sự cố.")
    return "Ví dụ TreeSHAP do người dùng chọn", lines


def build(job, meta, stats, model, example):
    """Avoid repurposing free-form event text, addresses or notes for a redacted copy."""
    summary = job["summary"]
    net = summary.get("network") or {}
    mode = summary.get("analysis_mode")
    samples = summary.get("samples")
    wifi = summary.get("wireless_samples", samples if job["kind"] == "csv" or not net else None)
    source = SOURCES.get(job["mode"], "Không rõ nguồn")
    if not meta["redact_network"]:
        source += " · " + job["filename"]
    else:
        source += " · Đã ẩn tên tệp và định danh mạng"
    scope = MODES.get(mode, "Wi-Fi" if job["kind"] == "csv" else "Chưa xác định")
    if net.get("packets") is not None:
        scope += f' · {net["packets"]} gói đã đọc'
    facts = [("Nguồn dữ liệu", source), ("Mã phiên", job["id"]), ("Phạm vi", scope),
             ("Hoàn tất xử lý", date_text(job.get("finished_at")))]
    sections = []
    if meta["network_only"]:
        if example is not None:
            raise ServiceError("report_example", "Phiên mạng này không có mẫu Wi-Fi để giải thích.", 409)
        ai = net.get("ai") or {}
        predictions = net.get("predictions")
        state = "Chưa có bằng chứng phân loại luồng trong phiên."
        if predictions:
            state = f"Có {predictions} dự đoán luồng trong phiên."
            if ai.get("algorithm"):
                state += " Thuật toán đã ghi nhận " + ai["algorithm"] + "."
        elif ai.get("status") == "untrained":
            state = "Mô hình mạng chưa được huấn luyện tại thời điểm xử lý."
        retained = net.get("retained") or {}
        metrics = [
            ("Gói đã đọc", net.get("packets")), ("Gói còn lưu", retained.get("packets")),
            ("Dung lượng (B)", net.get("bytes")), ("Luồng", net.get("flows")),
            ("Truy vấn DNS", (net.get("dns") or {}).get("queries")), ("Dự đoán luồng", predictions),
            ("Cảnh báo mạng", meta.get("network_events_total")), ("Nhóm sự kiện", net.get("incidents")),
        ]
        return dict(title="Tóm tắt lưu lượng mạng", facts=facts, metrics=metrics,
                    network={"packets": net.get("packets")}, distribution=[],
                    note="Thống kê tính trên phiên đã chọn. Số gói còn lưu chỉ phản ánh phạm vi tra cứu chi tiết.",
                    sections=[("AI mạng", [state]), ("Giới hạn quan sát", [
                        "Số cảnh báo phản ánh các dấu hiệu được ghi nhận, chưa xác nhận sự cố. "
                        "Không thể suy ra mức độ an toàn khi chưa thấy cảnh báo."])])
    digest = summary.get("model_checksum")
    version = "Không có thông tin phiên bản"
    if digest and model and digest == model["checksums"].get(Path(MODEL_PATH).name) and (
        summary.get("feature_schema_checksum") == model["schema"]["checksum"]
    ):
        algorithm = "LightGBM" if model.get("algorithm") == "LGBMClassifier" else model["algorithm"]
        version = f'{algorithm} · {model["dataset"]} · SHA-256 {digest[:12]}…'
    elif digest:
        version = f"SHA-256 {digest[:12]}… · Chưa xác minh được thuật toán"
    facts.append(("Mô hình phiên", version))
    counts = summary.get("class_counts") or {}
    classified = summary.get("predicted_samples")
    consistent = all(isinstance(counts.get(key), int) for key in LABELS) and (
        sum(counts[key] for key in LABELS) == classified
    )
    flagged = classified - counts["normal"] if consistent else None

    def share(n):
        return n / classified if consistent and classified else None

    distribution = []
    for key in LABELS:
        score = (stats.get("scores") or {}).get(key, {})
        distribution.append((key, counts.get(key), share(counts.get(key)), score.get("score"), score.get("n", 0)))
    metrics = [
        ("Dòng CSV đã đọc" if job["kind"] == "csv" else "Khung Wi-Fi đã đọc", wifi),
        ("Đã phân loại", classified), ("Thiếu dữ liệu", summary.get("insufficient_samples")),
        ("Điểm thấp", summary.get("low_confidence_samples")), ("AI đánh dấu", flagged),
        ("Tỷ lệ AI đánh dấu", percent(share(flagged))), ("Chi tiết Wi-Fi còn lưu", job["retained_rows"]),
        ("Cảnh báo Wi-Fi hợp lệ", meta["total_alerts"]),
    ]
    if mode == "hybrid":
        facts.append(("Mạng cùng phiên", f'{meta["network_events_total"]} cảnh báo mạng ngoài AI Wi-Fi'))
    reference = summary.get("metrics") or {}
    if reference.get("evaluated_rows"):
        comparison = (f'{reference["correct"]}/{reference["evaluated_rows"]} dự đoán khớp nhãn gốc. '
                      f'{reference["excluded_insufficient_rows"]} dòng có nhãn thiếu dữ liệu để phân loại. '
                      'Kết quả chỉ áp dụng cho tệp này.')
    elif reference.get("labeled_rows"):
        comparison = "Tệp có nhãn nhưng chưa có mẫu đủ dữ liệu để đối chiếu."
    else:
        comparison = "Chưa có nhãn gốc để kiểm chứng."
    sections.append(("Đối chiếu với dữ liệu đầu vào", [comparison]))
    if example:
        sections.append(_example(job, example))
    sections.append(("Cách đọc kết quả", [
        "Cảnh báo có thể nhóm nhiều mẫu hoặc do người dùng đề nghị kiểm tra. "
        "Một dự đoán bất thường chưa xác nhận tấn công.",
        "Điểm trung bình chỉ dùng các dòng còn lưu có điểm. Thống kê theo lớp lấy từ toàn phiên.",
    ]))
    note = ("Mẫu số của tỷ lệ theo lớp là số mẫu đã phân loại, gồm cả mẫu điểm thấp. "
            "Các mẫu thiếu dữ liệu bị loại khỏi mẫu số. Điểm phân loại chưa hiệu chỉnh, "
            "không phải xác suất bị xâm nhập.")
    return dict(title="Tóm tắt AI Wi-Fi", facts=facts, metrics=metrics, distribution=distribution,
                timeline=None, sections=sections, note=note)
