"""One bounded, auto-detecting CSV reader for preview and offline inference."""

import csv
import math
import re
import threading
from collections import Counter
from functools import lru_cache
from itertools import chain
from pathlib import Path
from typing import Iterator

import numpy as np
import pandas as pd

from file_manager import LABEL_MAPPING

from ..config import AWID_WIDTHS
from .analysis_errors import AnalysisError
from .analysis_types import AnalysisConfig, InputChunk, check_cancel
from .awid_mapping import extract_values, feature_mapping, required_fields, scalar_value, schema_document
from .feature_schema import FeatureSchema
from .frame_view import FIELDS, MAC, project

CSV_LABELS = {**LABEL_MAPPING, **{str(key): key for key in LABEL_MAPPING.values()}}
_MISSING = {"", "?"}
_BOOL = {"True": "1", "False": "0"}
# Half a ULP above float32.max rounds to infinity. A nine-digit CSV
# representation of float32.max itself can be slightly above its exact value.
_OVERFLOW = float(2**128 - 2**103)
_CONTROLS = re.compile(rb"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DOMAINS = {
    "wlan.fc.type": (0, 3), "wlan.fc.subtype": (0, 15), "wlan.fc.ds": (0, 3),
    "wlan.frag": (0, 15), "wlan.qos.tid": (0, 15), "wlan.qos.priority": (0, 7),
    "wlan.qos.ack": (0, 3), "data.len": (0, 2**31 - 1), "radiotap.datarate": (0, _OVERFLOW),
}
_WIRESHARK_SUMMARY = {"No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"}


def _label(value: str, row: int) -> int:
    try:
        return CSV_LABELS[value.strip().lower()]
    except KeyError as exc:
        raise AnalysisError(
            "unknown_label", f"CSV dòng {row}, cột class: cần Normal, Flooding, Impersonation, Injection hoặc ID 0–3."
        ) from exc


def _identify(header, schema, mapping, info):
    """Inspect names before pandas can make duplicates appear unique."""
    columns = schema_document()["columns"]
    names = set(header)
    width = len(header)
    tech = required_fields(mapping)
    # Derived features are legitimate column names in a prepared CSV; they are
    # computed, not aliases of an AWID column, so they must not read as conflicts.
    aliases = {e["awid_field"] for e in mapping if e["conversion"] != "derived"}
    named = names.intersection(schema.names)
    info.update(column_count=width, ignored_columns=[])

    if width in AWID_WIDTHS and (header == columns[:width] or not names.intersection([*columns, *tech, *schema.names])):
        # Never rename, deduplicate, or reorder the publisher's two identically
        # named QoS fields. This exception applies to the exact schema only.
        info.update(has_header=header == columns[:width], has_labels=width == len(columns))
        return

    if named:
        sources = {n: n for n in schema.names if n in named}
        info.update(layout="features", sources=sources)
        consumed = named | {"class"}
    elif names.intersection(tech):
        sources = {}
        for e in mapping:
            actual = [f for f in (e["tshark_field"], e.get("alternate_field")) if f in names]
            if actual:
                sources[e["feature"]] = " / ".join(actual)
        info.update(layout="tshark", sources=sources)
        consumed = set(tech) | set(FIELDS) | {"class", "frame.number", "frame.protocols"}
    elif _WIRESHARK_SUMMARY <= names:
        info.update(has_header=True, has_labels=False, sources={}, missing_features=list(schema.names))
        raise AnalysisError("csv_evidence", "Bảng tóm tắt Wireshark thiếu trường kỹ thuật 802.11. "
                            "Dùng PCAP/PCAPNG Wi-Fi gốc hoặc xuất CSV với tên trường TShark đầy đủ.")
    elif width in {len(schema.names), len(schema.names) + 1}:
        info.update(has_header=False)
        raise AnalysisError("csv_evidence", f"Không thể suy ra thứ tự {len(schema.names)} đặc trưng. "
                            "Cần tiêu đề feat_N đúng mô hình.")
    else:
        raise AnalysisError("csv_schema", f"CSV dòng 1 có {width} cột. Cần AWID 2 (154/155 cột), CSV có tiêu đề "
                            f"{len(schema.names)} đặc trưng hoặc trường kỹ thuật 802.11. Dùng UTF-8 và dấu phẩy, "
                            "không dùng CSV báo cáo.")

    # Derived features are computed from address columns, never named explicitly,
    # so they are absent from `sources` by construction.
    info.update(has_header=True, has_labels="class" in names,
                missing_features=[n for n in schema.names
                                  if n not in sources and not n.startswith("d_")],
                ignored_columns=[n for n in header if n not in consumed])
    repeated = [n for n, count in Counter(header).items() if count > 1]
    if repeated:
        raise AnalysisError("csv_schema", f"CSV dòng 1 trùng tên cột {', '.join(repeated)}. "
                            "Tên lặp của AWID 2 chỉ hợp lệ với toàn bộ tiêu đề chuẩn đúng vị trí.")
    if any(not n.strip() or n != n.strip() for n in header):
        raise AnalysisError("csv_schema", "CSV dòng 1 có tên cột trống hoặc thừa khoảng trắng. Kiểm tra tiêu đề gốc.")
    if named:
        if conflicts := names.intersection(set(tech) | aliases):
            raise AnalysisError("csv_schema", "Cột kỹ thuật trùng nguồn với feat_N: " + ", ".join(sorted(conflicts)))
        if info["missing_features"]:
            raise AnalysisError("csv_schema", "CSV đã chuẩn bị thiếu cột: " + ", ".join(info["missing_features"]))
    else:
        if conflicts := names.intersection(aliases - set(tech)):
            raise AnalysisError("csv_schema", "Không trộn tên AWID cũ với TShark. Kiểm tra tiêu đề AWID 2 tại cột "
                                + ", ".join(sorted(conflicts)))
        if not any(n.startswith(("wlan.", "radiotap.")) for n in names.intersection(tech)):
            raise AnalysisError("csv_evidence", "Các trường chung như frame.len không xác minh được nguồn 802.11. "
                                "Cần trường WLAN hoặc Radiotap có ánh xạ đã kiểm chứng.")


def _records(source, config, cancel):
    consumed = number = 0
    while True:
        check_cancel(cancel)
        raw = source.readline(config.max_line_bytes + 1)
        if not raw:
            return
        number += 1
        consumed += len(raw)
        if consumed > config.max_csv_bytes:
            raise AnalysisError("input_limit", "Dung lượng CSV vượt giới hạn cấu hình.")
        if len(raw) > min(config.max_line_bytes, config.chunk_bytes):
            raise AnalysisError("csv_line_limit", f"CSV dòng {number} vượt giới hạn độ dài cho phép.")
        if _CONTROLS.search(raw):
            raise AnalysisError("invalid_csv", f"CSV dòng {number} chứa dữ liệu nhị phân hoặc ký tự điều khiển. "
                                "Chọn đúng tệp hoặc xuất lại bằng UTF-8.")
        try:
            text = raw.decode("utf-8-sig" if number == 1 else "utf-8")
            values = next(csv.reader([text], strict=True))
        except (UnicodeError, csv.Error, StopIteration) as exc:
            raise AnalysisError("invalid_csv", f"CSV dòng {number} sai mã UTF-8, dấu ngoặc kép hoặc chứa trường "
                                "nhiều dòng. Xuất lại với một bản ghi trên mỗi dòng.") from exc
        if not values:
            raise AnalysisError("empty_record", f"CSV dòng {number} trống. Hãy kiểm tra bản ghi gốc.")
        yield number, values, len(raw)


@lru_cache(maxsize=4096)
def _cached_scalar(text, field_type):
    # Cache only low-cardinality model scalars, never free-form metadata.
    number = scalar_value(text, field="AWID", field_type=field_type)
    if abs(number) >= _OVERFLOW:
        raise ValueError
    return number


def _numeric(text, field_type="FT_FLOAT"):
    if not text.isascii() or "_" in text:
        raise ValueError
    parse = _cached_scalar if len(text) <= 64 else _cached_scalar.__wrapped__
    return parse(text, field_type)


def _error(row, field, detail="giá trị sai kiểu hoặc ngoài miền cho phép"):
    return AnalysisError("invalid_field", f"CSV dòng {row}, cột {field}: {detail}. "
                         "Kiểm tra đơn vị và định dạng gốc. Dùng ? hoặc ô trống khi thiếu dữ liệu.")


def _awid_plan(mapping):
    # The raw publisher already extracted capability bits. Only TShark words
    # go through extract_values() and the historical bit-mask transforms.
    types, targets = {}, {}
    for position, e in enumerate(mapping):
        if e["conversion"] == "derived":
            # Derived features are computed from the address columns, not read
            # from an AWID positional index.
            continue
        kind = e["tshark_type"]
        if kind == "FT_STRING":  # AWID also serializes the 48-bit IV numerically.
            kind = "FT_UINT48"
        if e["conversion"] == "capability_bits" and not e["ap_only"]:
            kind = "FT_BOOLEAN"
        types[e["awid_index"]] = kind
        targets[e["awid_index"]] = position
    columns = schema_document()["columns"]
    for i, name in enumerate(columns):
        if name in {"frame.time_epoch", "frame.time_delta", "frame.time_delta_displayed", "frame.time_relative"}:
            types[i] = "FT_FLOAT"
        elif name in {"frame.interface_id", "frame.dlt", "radiotap.version", "radiotap.pad", "wlan.fc.version",
                      "wlan.duration", "wlan.seq", "radiotap.antenna"}:
            types[i] = "FT_UINT32"
        elif name.startswith(("radiotap.present.", "radiotap.flags.", "radiotap.channel.type.")) or name in {
            "frame.marked", "frame.ignored", "wlan.fc.order",
        }:
            types.setdefault(i, "FT_BOOLEAN")
    return [(i, columns[i], kind, _DOMAINS.get(columns[i]), targets.get(i)) for i, kind in sorted(types.items())]


def _raw_row(values, plan, number, vector=None, mapping=None):
    for i, field, kind, bounds, target in plan:
        text = values[i].strip()
        if text in _MISSING:
            continue
        try:
            if "," in text:
                # Only the two explicitly supported Radiotap aggregates
                # produce a scalar. Other repeats fail in the shared parser.
                value = scalar_value(text, field=field, field_type=kind)
                values[i] = str(int(value))
            elif kind == "FT_BOOLEAN":
                text = _BOOL.get(text, text)
                if text not in {"0", "1"}:
                    value = _numeric(text)
                    if value not in {0, 1}:
                        raise ValueError
                    text = str(int(value))
                values[i] = text
                value = 1.0 if text == "1" else 0.0
            else:
                value = _numeric(text, kind)
                if bounds and not bounds[0] <= value <= bounds[1]:
                    raise ValueError
        except (ValueError, OverflowError) as exc:
            raise _error(number, field) from exc
        if target is not None and vector is not None:
            vector[target] = value
    _check_lengths(values[7], values[8], number)
    if vector is not None and mapping is not None:
        derive_awid(values, mapping, vector)
    return values


def derive_awid(values, mapping, vector):
    """Fill derived columns of the vector from the raw address positions."""
    from .derived import derive

    inputs = {name: (values[i] if i < len(values) else "") for name, i in ADDRESS_POSITIONS.items()}
    computed = derive(inputs)
    for position, e in enumerate(mapping):
        if e["conversion"] == "derived":
            vector[position] = computed[e["feature"]]


ADDRESS_POSITIONS = {"wlan.ra": 75, "wlan.da": 76, "wlan.ta": 77, "wlan.sa": 78, "wlan.bssid": 79}


def _check_lengths(length, captured, number):
    # frame.cap_len is no longer a model feature but the CSV may still carry it;
    # the length invariant is only checkable when both columns are present.
    if length is not None and captured is not None and length.strip() not in _MISSING and captured.strip() not in _MISSING:
        if _numeric(captured.strip()) > _numeric(length.strip()):
            raise _error(number, "frame.cap_len", "số byte đã thu vượt quá frame.len")


def _wireless_evidence(values):
    """Validate a positional signature, independently of inference coverage."""
    def number(i):
        text = values[i].strip()
        return None if text in _MISSING else _numeric(text)

    length, captured, radio = number(7), number(8), number(13)
    combined, kind, subtype = number(63), number(65), number(66)
    if not length or not captured or captured > length:
        return False
    if combined is None and (kind is None or subtype is None):
        return False
    if combined is not None:
        if not 0 <= combined <= 63:
            return False
        if kind is not None and int(combined) >> 4 != kind:
            return False
        if subtype is not None and int(combined) & 15 != subtype:
            return False
    return bool((radio is not None and 8 <= radio <= length) or any(MAC.fullmatch(v.strip()) for v in values[75:80]))


def _prepared_row(values, positions, number):
    result = []
    for field, i, boolean in positions:
        text = values[i].strip()
        try:
            if boolean:
                text = _BOOL.get(text, text)
            result.append(math.nan if text in _MISSING else _numeric(text))
        except (ValueError, OverflowError) as exc:
            raise _error(number, field) from exc
    return result


def _tshark_row(values, positions, defaults, mapping, number):
    fields = defaults.copy()
    for name, index in positions.items():
        value = values[index].strip()
        fields[name] = "" if value in _MISSING else value
        if name in defaults and (not value.isascii() or "_" in value):
            raise _error(number, name)
    for name, kind in (("frame.number", "FT_UINT32"), ("frame.time_epoch", "FT_FLOAT")):
        if value := fields.get(name):
            try:
                if _numeric(value, kind) <= 0 and name == "frame.number":
                    raise ValueError
            except (ValueError, OverflowError) as exc:
                raise _error(number, name) from exc
    try:
        result = extract_values(fields, mapping)
    except AnalysisError as exc:
        field = max((key for key in fields if key in str(exc)), key=len,
                    default="wlan.tpcrep.link_mrg / wlan.tpcrep.reserved")
        raise _error(number, field, "giá trị lặp, mơ hồ" if exc.code == "ambiguous_field" else
                     "sai kiểu dữ liệu TShark hoặc vượt miền giá trị") from exc
    _check_lengths(fields.get("frame.len"), fields.get("frame.cap_len"), number)
    if stack := fields.get("frame.protocols"):
        if not {"wlan", "radiotap"}.intersection(stack.split(":")):
            raise _error(number, "frame.protocols", "khung không có IEEE 802.11 hoặc Radiotap")
    elif (any(fields.get(f) for f in ("frame.len", "frame.cap_len", "data.len"))
          and not any(fields.get(f) and f.startswith(("wlan.", "radiotap.")) for f in defaults)):
        raise AnalysisError("csv_evidence", f"CSV dòng {number} chỉ có độ dài chung, chưa xác minh được khung "
                            "802.11. Xuất thêm frame.protocols hoặc trường WLAN/Radiotap quan sát được.")
    for entry, value in zip(mapping, result):
        if math.isnan(value):
            continue
        field = entry["tshark_field"]
        bounds = _DOMAINS.get(field)
        if abs(value) >= _OVERFLOW or (bounds and not bounds[0] <= value <= bounds[1]):
            raise _error(number, field)
    return result, project(fields), fields.get("frame.time_epoch") or None


def iter_csv_chunks(
    path: Path, schema: FeatureSchema, config: AnalysisConfig, cancel: threading.Event | None = None,
    *, info: dict | None = None,
) -> Iterator[InputChunk]:
    """Ignore legacy layout hints. Only verified names or AWID positional evidence select a reader."""
    mapping = feature_mapping(schema)
    info = {} if info is None else info
    info.clear()
    rows, indices, labels, timestamps, frames = [], [], [], [], []
    pending_bytes = processed_bytes = count = 0

    def chunk():
        frame = (pd.DataFrame(rows, columns=schema.names, dtype=np.float32) if prepared
                 else pd.DataFrame(rows, dtype=object))
        features = None if prepared else pd.DataFrame(vectors[:len(rows)], columns=schema.names, copy=True)
        return InputChunk(frame, tuple(indices), tuple(timestamps), tuple(labels), processed_bytes,
                          prepared, tuple(frames), features)

    with path.open("rb") as source:
        records = _records(source, config, cancel)
        first = next(records, None)
        if first is None:
            raise AnalysisError("empty_input", "CSV trống. Chọn tệp có dữ liệu.")
        _, header, size = first
        _identify(header, schema, mapping, info)
        layout, width = info.get("layout", "awid"), info["column_count"]
        prepared = layout != "awid"
        if not prepared:
            plan = _awid_plan(mapping)
            vectors = np.empty((config.chunk_rows, len(mapping)), dtype=np.float32)
        if info["has_header"]:
            processed_bytes = size
        else:
            # Preserve row one. Validate two records even if chunk_rows is one.
            second = next(records, None)
            if second is None:
                raise AnalysisError("csv_evidence", "Một dòng chưa đủ để nhận diện AWID 2 không tiêu đề. "
                                    "Cần thêm tiêu đề chuẩn từ awid2_schema.json.")
            for n, values, _ in (first, second):
                if len(values) != width:
                    raise AnalysisError("csv_width", f"CSV dòng {n} có {len(values)} cột, cần {width} cột.")
                if info["has_labels"]:
                    _label(values[-1], n)
                if not _wireless_evidence(_raw_row(values, plan, n)):
                    raise AnalysisError("csv_evidence", f"CSV dòng {n} thiếu căn cứ nhận diện 802.11 theo vị trí "
                                        "AWID 2. Cần tiêu đề chuẩn từ awid2_schema.json.")
            records = chain((first, second), records)

        label_index = (header.index("class") if prepared else width - 1) if info["has_labels"] else None
        if layout == "awid":
            info.update(layout=layout, missing_features=[], sources={e["feature"]: e["awid_field"] for e in mapping})
        elif layout == "features":
            positions = [(e["feature"], header.index(e["feature"]), e["tshark_type"] == "FT_BOOLEAN")
                         for e in mapping]
        else:
            defaults = dict.fromkeys(required_fields(mapping), "")
            selected = set(defaults) | set(FIELDS) | {"frame.number", "frame.protocols"}
            positions = {name: i for i, name in enumerate(header) if name in selected}

        for number, values, size in records:
            check_cancel(cancel)
            if rows and pending_bytes + size > config.chunk_bytes:
                yield chunk()
                rows, indices, labels, timestamps, frames = [], [], [], [], []
                pending_bytes = 0
            if len(values) != width:
                raise AnalysisError("csv_width", f"CSV dòng {number} có {len(values)} cột, cần {width} cột. "
                                    "Kiểm tra dấu phân cách và trường có dấu phẩy.")
            if count >= config.max_rows:
                raise AnalysisError("row_limit", f"CSV vượt giới hạn {config.max_rows} bản ghi.")
            labels.append(_label(values[label_index], number) if label_index is not None else None)
            timestamp = None
            if layout == "awid":
                vector = vectors[len(rows)]
                vector.fill(np.nan)
                row = _raw_row(values, plan, number, vector, mapping)
                if label_index is not None:
                    row.pop()
            elif layout == "features":
                row = _prepared_row(values, positions, number)
            else:
                row, frame, timestamp = _tshark_row(values, positions, defaults, mapping, number)
                frames.append(frame)
            rows.append(row)
            indices.append(number)
            timestamps.append(timestamp)
            processed_bytes += size
            pending_bytes += size
            count += 1
            if len(rows) == config.chunk_rows:
                yield chunk()
                rows, indices, labels, timestamps, frames = [], [], [], [], []
                pending_bytes = 0
        if rows:
            yield chunk()
    if count == 0:
        raise AnalysisError("empty_input", "CSV chỉ có tiêu đề. Cần ít nhất một bản ghi dữ liệu.")
