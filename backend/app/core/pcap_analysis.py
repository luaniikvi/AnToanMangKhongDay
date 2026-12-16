"""Single source order. Only eligible original wireless frames reach AWID."""
from contextlib import closing, ExitStack
from pathlib import Path
import threading

import pandas as pd

from .analysis_errors import AnalysisError
from .analysis_types import AnalysisConfig, InputChunk, check_cancel
from .awid_mapping import extract_values, feature_mapping
from .capture_file import CaptureInfo, WIFI_LINK_TYPES
from .feature_schema import FeatureSchema
from .tshark import TShark, process_lines, plain_profile
from .frame_view import project
from .multilayer import CaptureSession


def mapping_for(info, schema, mode):
    if mode == "network" or not WIFI_LINK_TYPES.keys() & set(info.link_types):
        return ()
    return feature_mapping(schema)


def scoped_records(path, tool, mapping, cancel, key):
    """The keyed process sees only ciphertext from the approved station and AP."""
    ap, sta = key.scope["bssid"], key.scope["device"]
    expr = (f"wlan.fc.type==2 && wlan.fc.protected==1 && wlan.bssid=={ap} && "
            f"((wlan.ta=={sta} && wlan.ra=={ap}) || (wlan.ra=={sta} && wlan.ta=={ap}))")
    with key.profile() as profile:
        # Private directory owned by the ephemeral profile, removed on every exit.
        target = Path(profile["env"]["WIRESHARK_CONFIG_DIR"]) / "scoped.pcapng"
        args = [str(tool.path), "-n", "-r", str(path), "-o", "wlan.enable_decryption:FALSE",
                "-o", "wlan.defragment:FALSE", "-Y", expr, "-w", str(target)]
        with plain_profile() as plain, closing(process_lines(args, tool.config, cancel, **plain)) as lines:
            for _ in lines:
                check_cancel(cancel)
        with closing(tool.iter_fields(target, mapping, cancel, profile=profile)) as records:
            yield from records


def iter_pcap_chunks(path: Path, schema: FeatureSchema, config: AnalysisConfig,
                     tool: TShark, info: CaptureInfo, cancel: threading.Event | None = None,
                     *, session=None, live_packets=None, interface=None):
    session = session or CaptureSession()
    mapping = mapping_for(info, schema, session.mode)
    rows, indices, timestamps, frames = [], [], [], []
    pending_bytes = count = cap_bytes = 0

    def chunk():
        session.flush()
        return InputChunk(pd.DataFrame(rows, columns=schema.names), tuple(indices), tuple(timestamps),
                          (None,) * len(rows), cap_bytes, True, tuple(frames))

    with ExitStack() as stack:
        key = session.key
        second = None
        if key:
            if not mapping or session.mode != "auto":
                raise AnalysisError("key_scope", "Cần capture 802.11 ở chế độ tự động để dùng khóa phiên.")
            second = stack.enter_context(closing(scoped_records(path, tool, mapping, cancel, key)))
        records = stack.enter_context(closing(tool.iter_fields(path, mapping, cancel)))
        for fields in records:
            check_cancel(cancel)
            count += 1
            if count > min(info.packets, config.max_rows) or fields.get("frame.number") != str(count):
                raise AnalysisError("packet_count", "TShark frame sequence differs from capture inspection")
            record_bytes = sum(len(v.encode("utf-8")) for v in fields.values() if v)
            if session.packets and (len(session.packets) >= config.chunk_rows or pending_bytes + record_bytes > config.chunk_bytes):
                yield chunk()
                rows, indices, timestamps, frames = [], [], [], []
                pending_bytes = 0
            if record_bytes > config.chunk_bytes:
                raise AnalysisError("chunk_limit", f"Frame {count} exceeds the chunk byte limit")
            number = count
            if live_packets is not None:
                number = live_packets[count-1].index
                fields["frame.number"] = str(number)
                fields["frame.interface_name"] = interface or ""
            decoded = None
            if key and key.matches(fields):
                decoded = next(second, None)
                if not decoded or not key.matches(decoded) or any(
                    fields.get(k) != decoded.get(k) for k in
                    ("frame.time_epoch", "frame.len", "frame.cap_len", "wlan.ta", "wlan.ra", "wlan.seq")
                ):
                    raise AnalysisError("key_alignment", "Không ghép được khung gốc với lượt giải mã.")
                for k in ("frame.number", "frame.interface_name", "frame.interface_id", "frame.section_number"):
                    decoded[k] = fields.get(k, "")
            if session.feed(fields, decoded):
                rows.append(extract_values(fields, mapping))
                frames.append(project(fields))
                indices.append(number)
                timestamps.append(fields.get("frame.time_epoch") or None)
            cap_bytes += int(fields["frame.cap_len"])
            pending_bytes += record_bytes
        if count != info.packets or (second and next(second, None) is not None):
            raise AnalysisError("packet_count", "Số khung đọc được khác phạm vi đã kiểm tra.")
        if session.packets:
            yield chunk()
