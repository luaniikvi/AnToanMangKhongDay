"""Constructed FILE fixtures only, never transmitted or captured traffic.

These bytes verify parser/extractor contracts, not attacks or detection efficacy.
"""

import struct


def wifi_frames(*, radiotap=True, capabilities=0xffff):
    header = bytes.fromhex("80000000ffffffffffff0200000000010200000000011000")
    fixed = struct.pack("<QHH", 0, 100, capabilities)
    # Valid SSID/rates/channel/TIM/country/TPC/RSN IEs with known scalar values.
    rsn = bytes.fromhex("0100000fac040100000fac040100000fac02c100")
    tags = (b"\x00\x08CONTRACT\x01\x01\x82\x03\x01\x06\x05\x04\x00\x01\x00\x00"
            + b"\x07\x06USI\x01\x0b\x14" + b"\x23\x02\xf6\x07" + bytes([48, len(rsn)]) + rsn)
    beacon = header + fixed + tags
    assoc = bytes.fromhex("000000000200000000010200000000020200000000011000") + struct.pack("<HH", 0x0031, 10) + b"\x00\x08CONTRACT\x01\x01\x82"
    action = bytes.fromhex("d00000000200000000010200000000020200000000011000") + bytes.fromhex("030001000000003012")
    data = bytes.fromhex("080000000200000000010200000000020200000000011000") + bytes.fromhex("aaaa0300000088b5") + b"contract"
    ba = bytes.fromhex("94000000020000000001020000000002") + struct.pack("<HH", 5, 0x1230) + b"\x00" * 8
    frames = [beacon, assoc, action, data, ba]
    if radiotap:
        # Flags/rate/channel/signal present, rate=1 Mbps, 2412 MHz, -42 dBm.
        radio = struct.pack("<BBHI", 0, 0, 15, 0x2e) + struct.pack("<BBHHb", 0, 2, 2412, 0xa0, -42)
        frames = [radio + frame for frame in frames]
    return frames


def pcap_bytes(frames=None, *, link=127, endian="<", nanoseconds=False):
    frames = wifi_frames(radiotap=link == 127) if frames is None else frames
    magic = 0xa1b23c4d if nanoseconds else 0xa1b2c3d4
    return struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, link) + b"".join(
        struct.pack(endian + "IIII", index + 1, 0, len(frame), len(frame)) + frame
        for index, frame in enumerate(frames)
    )


def ng_block(kind, body, endian="<"):
    body += b"\x00" * (-len(body) % 4)
    length = len(body) + 12
    return struct.pack(endian + "II", kind, length) + body + struct.pack(endian + "I", length)


def pcapng_bytes(frames=None, *, links=(127,), endian="<", simple=False):
    frames = wifi_frames() if frames is None else frames
    section = ng_block(0x0a0d0d0a, struct.pack(endian + "IHHq", 0x1a2b3c4d, 1, 0, -1), endian)
    interfaces = b"".join(ng_block(1, struct.pack(endian + "HHI", link, 0, 65535), endian) for link in links)
    packets = b""
    for index, frame in enumerate(frames):
        if simple:
            packets += ng_block(3, struct.pack(endian + "I", len(frame)) + frame, endian)
        else:
            packets += ng_block(6, struct.pack(endian + "IIIII", 0, 0, (index + 1) * 1_000_000, len(frame), len(frame)) + frame, endian)
    return section + interfaces + packets
