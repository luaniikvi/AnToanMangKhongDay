"""802.11-only feature extraction with explicit missing and ambiguous states."""

from pathlib import Path
import threading

import pandas as pd

from .analysis_errors import AnalysisError
from .analysis_types import AnalysisConfig, InputChunk, check_cancel
from .awid_mapping import extract_values, feature_mapping
from .capture_file import CaptureInfo
from .feature_schema import FeatureSchema
from .tshark import TShark
from .frame_view import project


def iter_pcap_chunks(path: Path, schema: FeatureSchema, config: AnalysisConfig,
                     tool: TShark, info: CaptureInfo, cancel: threading.Event | None = None):
    mapping = feature_mapping(schema)
    rows, indices, timestamps = [], [], []
    frames = []
    pending_bytes = count = cap_bytes = 0
    records = tool.iter_fields(path, mapping, cancel)

    def chunk():
        return InputChunk(pd.DataFrame(rows, columns=schema.names), tuple(indices), tuple(timestamps),
                          (None,) * len(rows), cap_bytes, True, tuple(frames))

    try:
        for fields in records:
            check_cancel(cancel)
            count += 1
            if count > min(info.packets, config.max_rows):
                raise AnalysisError("packet_count", "TShark packet count exceeds structural inspection")
            if fields.get("_ws.malformed"):
                raise AnalysisError("malformed_frame", f"Frame {count}: TShark reports malformed data; refusing inference")
            # Link type is already verified from file headers; also require an
            # actual decoded Wi-Fi frame, not a Radiotap-only or IP-only record.
            if fields.get("wlan.fc.type") not in {"0", "1", "2"} or fields.get("frame.encap_type") not in {"20", "23"}:
                raise AnalysisError("not_80211", f"Frame {count}: no unambiguous supported 802.11 frame decoded")
            try:
                number = int(fields["frame.number"])
                if number != count:
                    raise ValueError("non-sequential frame number")
            except (KeyError, ValueError) as exc:
                raise AnalysisError("frame_number", "TShark did not preserve sequential source-frame numbers") from exc
            record_bytes = sum(len(value.encode("utf-8")) for value in fields.values())
            if rows and (len(rows) >= config.chunk_rows or pending_bytes + record_bytes > config.chunk_bytes):
                yield chunk()
                rows, indices, timestamps = [], [], []
                frames = []
                pending_bytes = 0
            if record_bytes > config.chunk_bytes:
                raise AnalysisError("chunk_limit", f"Frame {count} exceeds the chunk byte limit")
            rows.append(extract_values(fields, mapping))
            frames.append(project(fields))
            indices.append(number)
            timestamps.append(fields.get("frame.time_epoch") or None)
            cap_bytes += int(fields["frame.cap_len"])
            pending_bytes += record_bytes
        if count != info.packets:
            raise AnalysisError("packet_count", f"TShark decoded {count} frames but the file contains {info.packets}")
        if rows:
            yield chunk()
    finally:
        records.close()
