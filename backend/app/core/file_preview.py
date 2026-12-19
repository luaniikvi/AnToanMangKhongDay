"""Bounded offline inspection. No predictions, detector state, or database writes."""

from contextlib import closing
from itertools import islice

import numpy as np

from .analysis_errors import AnalysisError, CaptureToolError
from .analysis_types import AnalysisConfig, check_cancel
from .awid_mapping import extract_values, feature_mapping
from .capture_file import WIFI_LINK_TYPES
from .csv_analysis import iter_csv_chunks
from .errors import InputValidationError
from .explanations import GLOSSARY
from .file_analysis import _fingerprint, _input_hash, inspect_offline_capture
from .multilayer import wireless_eligibility
from .tshark import TShark
from .pcap_analysis import mapping_for
from .preprocessing import prepare_named_features, prepare_raw_awid

PREVIEW_ROWS = 128
CSV_FORMATS = {"awid": "CSV AWID 2", "features": "CSV đã chuẩn bị", "tshark": "CSV kỹ thuật TShark"}
_REASONS = {
    "invalid_capture": "Cấu trúc PCAP/PCAPNG bị hỏng hoặc sai chữ ký. Kiểm tra lại tệp gốc bằng Wireshark.",
    "empty_capture": "Bản ghi không có gói tin. Hãy chọn bản ghi có dữ liệu.",
    "missing_tshark": "Không tìm thấy TShark. Hãy cài TShark và kiểm tra đường dẫn cấu hình.",
    "unsupported_tshark": "Phiên bản TShark không tương thích. Hãy dùng bản 4.4.x, 4.6.x hoặc 5.0.x.",
    "field_mapping": "TShark thiếu trường bắt buộc hoặc sai kiểu. Kiểm tra bộ giải mã.",
    "field_type": "TShark trả về các kiểu trường mâu thuẫn. Kiểm tra bộ giải mã.",
    "tool_timeout": "TShark kiểm tra quá thời gian cho phép. Hãy thử với bản ghi nhỏ hơn.",
}


def _capture(lease, schema, config, tool_path, mode, cancel, result, meta):
    info = inspect_offline_capture(lease.path, lease.kind, config, cancel)
    mapping = mapping_for(info, schema, mode)
    result.update(total_rows=info.packets, link_types=info.link_types, has_labels=False)
    other = set(info.link_types).difference(WIFI_LINK_TYPES)
    if mode == "wireless" and other:
        raise AnalysisError("not_80211", "Chế độ Wi-Fi chỉ hỗ trợ 802.11 (105/127). Chọn Tự động để tách lưu lượng mạng.")
    if mapping and set(info.link_types) <= WIFI_LINK_TYPES.keys() and info.truncated_packets:
        raise AnalysisError("truncated_frames", "Có khung Wi-Fi bị cắt. Chọn bản ghi đầy đủ để phân loại AWID.")
    if mapping and 127 not in info.link_types:
        result["warnings"].append("802.11 thuần không có Radiotap. Các giá trị vô tuyến thiếu được giữ là NaN.")
    if other and mapping:
        result["warnings"].append("Bản ghi hỗn hợp. Chỉ khung IEEE 802.11 hợp lệ được đưa vào AWID 2.")
    tool = TShark(tool_path, config)
    result["tshark_version"] = tool.probe(mapping, cancel)["version"]
    meta["sources"] = {e["feature"]: e["tshark_field"] for e in mapping
                       if 127 in info.link_types or not e["tshark_field"].startswith("radiotap.")}
    values = []
    checked = 0
    with closing(tool.iter_fields(lease.path, mapping, cancel)) as records:
        sample = records if info.packets <= PREVIEW_ROWS else islice(records, PREVIEW_ROWS)
        for fields in sample:
            check_cancel(cancel)
            checked += 1
            if fields.get("frame.number") != str(checked) or checked > info.packets:
                raise AnalysisError("packet_count", "Thứ tự khung TShark không khớp cấu trúc bản ghi.")
            _, wifi = wireless_eligibility(fields, mode)
            if mode == "wireless" and not wifi:
                raise AnalysisError("not_80211", "Khung không phải IEEE 802.11. Hãy chọn Tự động.")
            if mapping and wifi:
                values.append(extract_values(fields, mapping))
    if checked != min(PREVIEW_ROWS, info.packets):
        raise AnalysisError("packet_count", "Số khung TShark đọc được không khớp cấu trúc bản ghi.")
    result.update(checked_rows=checked, complete_scan=checked == info.packets)
    return np.asarray(values, dtype=np.float32).reshape(-1, len(schema.names))


def _details(mapping, sources, matrix, capture, known):
    ratios = np.isfinite(matrix).mean(axis=0) if matrix is not None and len(matrix) else None
    types = next((i for i, e in enumerate(mapping) if e["awid_field"] == "wlan.fc.type"), None)
    for i, entry in enumerate(mapping):
        name, awid = entry["feature"], entry["awid_field"]
        source = sources.get(name)
        ratio = float(ratios[i]) if ratios is not None else None
        if not known:
            status = "Chưa xác định"
        elif source is None:
            status = "Không có trường nguồn" if capture else "Không có cột"
        elif ratio is None:
            status = "Chưa xác định"
        elif ratio == 1:
            status = "Đủ giá trị"
        elif ratio:
            status = "Có ô thiếu"
        elif (types is not None and awid.startswith("wlan_mgt.")
              and np.isin(matrix[:, types], [1, 2]).all()):
            status = "Không áp dụng cho loại khung đã xem"
        else:
            status = "Thiếu giá trị · Chưa xác định"
        yield dict(name=name, awid_field=awid, tshark_field=entry["tshark_field"],
                   meaning=GLOSSARY.get(awid, "Chưa xác định"), source=source, coverage=ratio, status=status)


def inspect_upload(lease, engine, settings, mode, cancel):
    schema = engine.schema
    mapping = feature_mapping(schema)
    config = AnalysisConfig(chunk_rows=PREVIEW_ROWS, max_csv_bytes=settings.csv_upload_bytes,
                            max_capture_bytes=settings.capture_upload_bytes)
    capture = lease.kind != "csv"
    original = _fingerprint(lease.path)
    digest = _input_hash(lease.path, cancel, lease.written)
    result = dict(filename=lease.filename, size=lease.written, format=lease.kind.upper(),
                  layout=lease.kind, total_rows=None, column_count=None, checked_rows=None, checked_samples=None,
                  has_labels=None, complete_scan=False, insufficient_samples=None, single_value_samples=None,
                  coverage=None, warnings=[], ignored_columns=[], sha256=digest, can_start=False)
    meta = {}
    matrix = None
    try:
        if capture:
            matrix = _capture(lease, schema, config, settings.tshark_path, mode, cancel, result, meta)
        else:
            with closing(iter_csv_chunks(lease.path, schema, config, cancel, info=meta)) as blocks:
                block = next(blocks)
            features = (prepare_named_features(block.prepared_frame, schema)
                        if block.prepared_frame is not None else prepare_raw_awid(block.frame, schema))
            matrix = features.to_numpy(dtype=np.float32)
            complete = block.bytes_processed == lease.written
            result.update(checked_rows=len(matrix), complete_scan=complete,
                          total_rows=len(matrix) if complete else None)
        result["checked_samples"] = len(matrix)
        if len(matrix):
            counts = np.isfinite(matrix).sum(axis=1)
            result.update(coverage=float(counts.sum() / matrix.size),
                          single_value_samples=int((counts == 1).sum()),
                          insufficient_samples=int((counts < engine.config.minimum_present_features).sum()))
            if result["single_value_samples"]:
                result["warnings"].append(
                    f"Có mẫu chỉ có 1/{len(schema.names)} giá trị. "
                    "Điểm mô hình chưa hiệu chỉnh, cần đối chiếu bằng chứng."
                )
            if result["insufficient_samples"]:
                result["warnings"].append("Mẫu thiếu toàn bộ đầu vào sẽ được ghi nhận thiếu dữ liệu và không phân loại.")
        if not result["complete_scan"]:
            result["warnings"].append("Độ phủ và số mẫu thiếu chỉ tính trên phần đã kiểm tra. Toàn tệp được xác thực khi phân tích.")
        mapped = len(meta["sources"])
        partial = 0 < mapped < len(mapping)
        if not mapped:
            reason = ("Chỉ phân tích mạng TCP/IP. Không dùng mô hình AWID 2."
                      if mode == "network" else "Bản ghi mạng không có liên kết Wi-Fi. Chỉ phân tích mạng, không dùng AWID 2.")
        elif capture and not len(matrix):
            reason = "Chưa thấy mẫu Wi-Fi trong phần đã xem. Chỉ áp dụng AWID 2 khi đọc được khung 802.11 hợp lệ."
            partial = True
        elif partial:
            reason = "Chỉ dùng các trường đã xác minh. Trường không có trong nguồn được giữ là NaN."
        else:
            reason = "Đã xác minh cấu trúc đầu vào. Độ phủ từng mẫu phụ thuộc vào dữ liệu thực có."
        result.update(status="Tương thích một phần" if partial else "Tương thích", reason=reason, can_start=True)
    except InputValidationError as exc:
        code = getattr(exc, "code", "incompatible_values")
        if code == "cancelled":
            raise
        reason = _REASONS.get(code, str(exc))
        if code in ("field_mapping", "field_type", "invalid_capture"):
            reason += " " + str(exc)[:400]
        if isinstance(exc, CaptureToolError) and code not in _REASONS:
            reason = "TShark chưa đọc được bản ghi. Kiểm tra đường dẫn và bộ giải mã. " + reason
        insufficient = code in {"csv_evidence", "empty_capture", "empty_input"} or isinstance(exc, CaptureToolError)
        result.update(status="Không đủ thông tin" if insufficient else "Không tương thích",
                      reason=reason[:4096], error_code=code)
    check_cancel(cancel)
    if original != _fingerprint(lease.path):
        raise AnalysisError("input_changed", "Tệp thay đổi trong lúc kiểm tra. Hãy chọn lại.")
    for key in ("layout", "column_count", "has_header", "has_labels", "ignored_columns"):
        if key in meta:
            result[key] = meta[key]
    result["format"] = CSV_FORMATS.get(result["layout"], result["format"])
    sources = meta.get("sources", {})
    missing = [n for n in schema.names if n not in sources]
    known = "sources" in meta
    result.update(mapped_count=len(sources) if known else None, missing_count=len(missing) if known else None,
                  missing_features=missing if known else [], features=list(_details(mapping, sources, matrix, capture, known)))
    return result
