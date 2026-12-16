"""Small deterministic capture files for offline regression tests, never sent."""

from ipaddress import ip_address
from struct import pack, unpack

CLIENT = ip_address("192.0.2.10").packed
SERVER = ip_address("198.51.100.53").packed
CLIENT_MAC = bytes.fromhex("020000000010")
SERVER_MAC = bytes.fromhex("020000000053")
EPOCH = 1_700_000_000


def _checksum(data):
    data += bytes(len(data) % 2)
    total = sum(unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total >> 16) + (total & 65535)
    return total ^ 65535


def _eth(payload, ethertype, reply=False):
    macs = CLIENT_MAC + SERVER_MAC if reply else SERVER_MAC + CLIENT_MAC
    return (macs + pack("!H", ethertype) + payload).ljust(60, b"\x00")


def _ip(payload, proto, reply=False, ipv6=False):
    if ipv6:
        src, dst = ip_address("2001:db8::10").packed, ip_address("2001:db8::53").packed
    else:
        src, dst = CLIENT, SERVER
    addrs = dst + src if reply else src + dst
    size = len(payload)
    check = _checksum(addrs + pack("!HH", proto, size) + payload)
    pos = 16 if proto == 6 else 6
    payload = payload[:pos] + pack("!H", check or 65535) + payload[pos + 2:]
    if ipv6:
        header = pack("!IHBB", 6 << 28, size, proto, 64) + addrs
        return _eth(header + payload, 0x86dd, reply)
    header = pack("!BBHHHBBH", 0x45, 0, 20 + size, 1, 0, 64, proto, 0) + addrs
    header = header[:10] + pack("!H", _checksum(header)) + addrs
    return _eth(header + payload, 0x0800, reply)


def _tcp(seq, ack, flags, reply=False):
    ports = (443, 49152) if reply else (49152, 443)
    return _ip(pack("!HHIIBBHHH", *ports, seq, ack, 80, flags, 8192, 0, 0), 6, reply)


def _dns(reply):
    ports = (53, 53001) if reply else (53001, 53)
    question = b"\x07example\x03org\x00" + pack("!HH", 1, 1)
    answer = pack("!HHHIH", 0xc00c, 1, 1, 300, 4) + SERVER if reply else b""
    message = pack("!6H", 0x0209, 0x8180 if reply else 0x0100, 1, int(reply), 0, 0) + question + answer
    return _ip(pack("!4H", *ports, 8 + len(message), 0) + message, 17, reply)


def _ethernet_frames():
    arp = pack("!HHBBH", 1, 0x0800, 6, 4, 2) + SERVER_MAC + SERVER + CLIENT_MAC + CLIENT
    return [
        _tcp(100, 0, 2), _tcp(200, 101, 18, True), _tcp(101, 201, 16),
        _dns(False), _dns(True), _ip(pack("!4H", 41234, 41235, 12, 0) + b"test", 17, ipv6=True),
        _eth(arp, 0x0806, True),
    ]


def _beacon():
    header = bytes.fromhex("80000000ffffffffffff") + SERVER_MAC * 2 + bytes(2)
    ssid = b"Sentinel-Test"
    fixed = pack("<QHH", 123456, 100, 0x0011)
    rsn = bytes.fromhex("0100000fac040100000fac040100000fac028000")
    tags = bytes([0, len(ssid)]) + ssid + bytes.fromhex("010482848b96030106") + bytes([48, len(rsn)]) + rsn
    return header + fixed + tags


def _pcap(link, frames):
    header = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, link)
    return header + b"".join(pack("<4I", EPOCH, i * 100000, len(f), len(f)) + f
                             for i, f in enumerate(frames))


def ethernet():
    return _pcap(1, _ethernet_frames())


def wifi():
    return _pcap(105, [_beacon()])


def radiotap():
    header = pack("<BBHIHHb", 0, 0, 13, 0x28, 2437, 0x00a0, -55)
    return _pcap(127, [header + _beacon()])


def _block(kind, body):
    body += bytes(-len(body) % 4)
    size = 12 + len(body)
    return pack("<II", kind, size) + body + pack("<I", size)


def mixed():
    """One PCAPNG section, two interfaces. Ethernet frames then a raw beacon."""
    data = _block(0x0a0d0d0a, pack("<IHHq", 0x1a2b3c4d, 1, 0, -1))
    for link in (1, 105):
        data += _block(1, pack("<HHI", link, 0, 65535))
    frames = [(0, f) for f in _ethernet_frames()] + [(1, _beacon())]
    for i, (iid, frame) in enumerate(frames):
        ts = EPOCH * 1_000_000 + i * 100_000
        data += _block(6, pack("<IIIII", iid, ts >> 32, ts & 0xffffffff, len(frame), len(frame)) + frame)
    return data


def protected_wifi(key, *, layered=False):
    """Encrypt offline observations with a throwaway test key. No radio access."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM

    def encrypted(client, packet_number, payload):
        prefix = bytes.fromhex("0841") + bytes(2)
        addresses = SERVER_MAC + client + SERVER_MAC
        header = prefix + addresses + bytes(2)
        aad = prefix[:2] + addresses + bytes(2)
        nonce = bytes(1) + client + packet_number.to_bytes(6, "big")
        content = bytes.fromhex("aaaa030000000800") + payload
        protected = AESCCM(key, tag_length=8).encrypt(nonce, content, aad)
        return header + bytes([packet_number]) + bytes.fromhex("00002000000000") + protected

    dns = encrypted(CLIENT_MAC, 1, _dns(False)[14:])
    if not layered:
        return _pcap(105, [dns])
    # A second sender intentionally uses the same throwaway fixture key, so the
    # test can detect a missing AP/station prefilter. The TLS body stays opaque.
    unrelated = encrypted(bytes.fromhex("020000000011"), 1, _dns(False)[14:])
    opaque = bytes.fromhex("1703030010") + bytes(range(16))
    tcp = pack("!HHIIBBHHH", 49152, 443, 123, 400, 80, 24, 8192, 0, 0)
    tls = encrypted(CLIENT_MAC, 2, _ip(tcp + opaque, 6)[14:])
    return _pcap(105, [_beacon(), unrelated, dns, tls])
