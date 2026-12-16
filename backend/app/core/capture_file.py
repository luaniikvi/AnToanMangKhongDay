"""Bounded structural validation of PCAP/PCAPNG before running TShark.

No packet payload is retained or parsed into invented model features here.
Link admission is separate from per-frame AWID eligibility.
"""

from dataclasses import asdict, dataclass
from pathlib import Path
import struct
import threading

from .analysis_errors import AnalysisError
from .analysis_types import AnalysisConfig, check_cancel


WIFI_LINK_TYPES = {105: "IEEE 802.11", 127: "Radiotap + IEEE 802.11"}
# NULL, Ethernet, RAW, LOOP, SLL, IPv4, IPv6, SLL2, and raw WLAN.
SUPPORTED_LINK_TYPES = {0, 1, 101, 108, 113, 228, 229, 276, *WIFI_LINK_TYPES}
MAX_PACKET_BYTES = 4 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class CaptureInfo:
    format: str
    link_types: tuple[int, ...]
    packets: int
    truncated_packets: int
    file_bytes: int

    def to_dict(self):
        return asdict(self)


def _fail(message: str):
    raise AnalysisError("invalid_capture", message)


def _packet_lengths(captured, original, snaplen):
    if captured == 0 or captured > original or captured > MAX_PACKET_BYTES or (snaplen and captured > snaplen):
        _fail("Invalid/unsupported packet lengths or snaplen (per-packet limit 4 MiB)")


def inspect_capture(path: Path, config: AnalysisConfig,
                    cancel: threading.Event | None = None) -> CaptureInfo:
    size = path.stat().st_size
    if size > config.max_capture_bytes:
        raise AnalysisError("input_limit", "Capture exceeds the 500 MiB maximum admission budget")
    packets = truncated = 0
    link_types = set()
    with path.open("rb") as source:
        magic = source.read(4)
        formats = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
                   b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
        if magic in formats:
            fmt = "pcap"
            endian = formats[magic]
            header = source.read(20)
            if len(header) != 20:
                _fail("Truncated PCAP header")
            major, minor, _, _, snaplen, network = struct.unpack(endian + "HHIIII", header)
            if (major, minor) != (2, 4) or not 0 < snaplen <= MAX_PACKET_BYTES:
                _fail("Unsupported PCAP version/snaplen")
            link_types.add(network & 0xffff)  # upper bits may contain FCS metadata
            while source.tell() < size:
                check_cancel(cancel)
                record = source.read(16)
                if len(record) != 16:
                    _fail("Truncated PCAP record header")
                _, _, caplen, original = struct.unpack(endian + "IIII", record)
                _packet_lengths(caplen, original, snaplen)
                if source.tell() + caplen > size:
                    _fail("Truncated PCAP packet data")
                source.seek(caplen, 1)
                packets += 1
                truncated += caplen < original
                if packets > config.max_rows:
                    raise AnalysisError("row_limit", "Capture exceeds the packet-count limit")
        elif magic == b"\x0a\x0d\x0d\x0a":
            fmt = "pcapng"
            source.seek(0)
            endian = None
            interfaces = []
            while source.tell() < size:
                check_cancel(cancel)
                start = source.tell()
                header = source.read(8)
                if len(header) != 8:
                    _fail("Truncated PCAPNG block header")
                section = header[:4] == b"\x0a\x0d\x0d\x0a"
                if section:
                    bom = source.read(4)
                    endian = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}.get(bom)
                    if endian is None:
                        _fail("Invalid PCAPNG byte-order magic")
                    interfaces = []
                if endian is None:
                    _fail("PCAPNG must begin with a section header")
                block_type, length = struct.unpack(endian + "II", header)
                if length < (28 if section else 12) or length % 4 or start + length > size:
                    _fail("Invalid/truncated PCAPNG block length")
                # Read fixed metadata only; skip payload/options even for huge blocks.
                source.seek(start + 8)
                fixed = source.read(min(20, length - 12))
                if section:
                    if struct.unpack(endian + "HH", fixed[4:8]) != (1, 0):
                        _fail("Unsupported PCAPNG section version")
                elif block_type == 0x0A:
                    raise AnalysisError("embedded_secrets", "PCAPNG chứa khối khóa giải mã. Hãy xuất bản sao không kèm khóa.")
                elif block_type == 1:
                    if len(fixed) < 8 or len(interfaces) >= 64:
                        _fail("Invalid/too many PCAPNG interfaces")
                    link, _, snaplen = struct.unpack(endian + "HHI", fixed[:8])
                    interfaces.append((link, snaplen))
                    link_types.add(link)
                elif block_type in (2, 6):
                    if len(fixed) < 20:
                        _fail("Truncated PCAPNG packet block")
                    interface = struct.unpack(endian + ("H" if block_type == 2 else "I"), fixed[:2 if block_type == 2 else 4])[0]
                    if interface >= len(interfaces):
                        _fail("PCAPNG packet references an undefined interface")
                    caplen, original = struct.unpack(endian + "II", fixed[12:20])
                    _packet_lengths(caplen, original, interfaces[interface][1])
                    if 32 + ((caplen + 3) & ~3) > length:
                        _fail("Truncated PCAPNG packet data")
                    packets += 1
                    truncated += caplen < original
                elif block_type == 3:
                    if not interfaces or len(fixed) < 4:
                        _fail("Invalid PCAPNG simple packet block")
                    original = struct.unpack(endian + "I", fixed[:4])[0]
                    caplen = min(original, interfaces[0][1] or original)
                    _packet_lengths(caplen, original, interfaces[0][1])
                    if 16 + ((caplen + 3) & ~3) != length:
                        _fail("Invalid PCAPNG simple packet length")
                    packets += 1
                    truncated += caplen < original
                if packets > config.max_rows:
                    raise AnalysisError("row_limit", "Capture exceeds the packet-count limit")
                source.seek(start + length - 4)
                if struct.unpack(endian + "I", source.read(4))[0] != length:
                    _fail("PCAPNG block length trailer mismatch")
                source.seek(start + length)
        else:
            _fail("File content is neither supported PCAP nor PCAPNG")
    unsupported = sorted(link_types - SUPPORTED_LINK_TYPES)
    if unsupported:
        raise AnalysisError("wrong_link_type", f"Kiểu liên kết chưa hỗ trợ {unsupported}")
    if not packets:
        raise AnalysisError("empty_capture", "No packets found in capture")
    return CaptureInfo(fmt, tuple(sorted(link_types)), packets, truncated, size)
