"""Summarize advertised 802.11 security and measured data-frame visibility.

Only accepts the two projections of the same frame, never keys or payloads.
This module cannot decrypt or change a capture.
"""

from .network.packets import integer, yes
from .wireless import unicast

AKM = {
    1: "802.1X", 2: "PSK", 3: "FT-802.1X", 4: "FT-PSK",
    5: "802.1X-SHA256", 6: "PSK-SHA256", 8: "SAE", 9: "FT-SAE",
    11: "Suite-B", 12: "Suite-B-192", 13: "FT-802.1X-SHA384",
    18: "OWE", 24: "SAE-EXT-KEY", 25: "FT-SAE-EXT-KEY",
}
CIPHER = {
    0: "Group", 1: "WEP-40", 2: "TKIP", 4: "CCMP-128", 5: "WEP-104",
    8: "GCMP-128", 9: "GCMP-256", 10: "CCMP-256",
}


def _bool(value):
    return True if yes(value) else False if value in ("0", "False", "false") else None


def _suites(fields, prefix):
    values = (fields.get(prefix + ".type") or "").split(",", 16)[:16]
    ouis = (fields.get(prefix + ".oui") or "").split(",", 16)[:16]
    expected = 0x000FAC if prefix.startswith("wlan.rsn.") else 0x0050F2
    result = set()
    for i, value in enumerate(values):
        code = integer(value)
        if code is None:
            continue
        if ouis[0] and (i >= len(ouis) or integer(ouis[i]) != expected):
            continue
        result.add(code)
    return result


def _ssid(value):
    if value and len(value) <= 64:
        try:
            name = bytes.fromhex(value).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            return None
        if name.isprintable() and name.strip():
            return name
    return None


def advertisement(fields):
    rsn = integer(fields.get("wlan.rsn.version")) == 1
    wpa = integer(fields.get("wlan.wfa.ie.wpa.version")) == 1
    privacy = _bool(fields.get("wlan.fixed.capabilities.privacy"))
    codes = _suites(fields, "wlan.rsn.akms")
    legacy = _suites(fields, "wlan.wfa.ie.wpa.akms")
    pairwise = _suites(fields, "wlan.rsn.pcs") | _suites(fields, "wlan.wfa.ie.wpa.ucs")
    group = _suites(fields, "wlan.rsn.gcs") | _suites(fields, "wlan.wfa.ie.wpa.mcs")
    mfpc = _bool(fields.get("wlan.rsn.capabilities.mfpc"))
    mfpr = _bool(fields.get("wlan.rsn.capabilities.mfpr"))
    pmf = "unknown"
    if mfpc and mfpr:
        pmf = "required"
    elif mfpc and mfpr is False:
        pmf = "optional"
    elif mfpc is False and mfpr is False:
        pmf = "disabled"
    elif mfpc is False and mfpr:
        pmf = "inconsistent"
    if rsn:
        if codes & {8, 9, 24, 25}:
            security = "WPA2/WPA3" if codes & {2, 4, 6} else "WPA3"
        elif codes & {12, 13}:
            security = "WPA3-Enterprise 192"
        elif 18 in codes:
            security = "OWE"
        elif codes & {2, 4, 6}:
            security = "WPA2"
        elif codes & {1, 3, 5, 11}:
            security = "RSN Enterprise (WPA2/WPA3)"
        else:
            security = "RSN"
        if wpa:
            security = "WPA/" + security
    elif wpa:
        security = "WPA"
    elif privacy is False:
        security = "Open"
    elif privacy is True:
        # Privacy=1 does not prove WEP when the information elements are absent.
        security = "WEP?" if "wlan.wfa.ie.wpa.version" in fields and "wlan.rsn.version" in fields else "Unknown"
    else:
        security = "Unknown"
    authentication = []
    if (codes | legacy) & {2, 4, 6, 8, 9, 24, 25}:
        authentication.append("Personal")
    if (codes | legacy) & {1, 3, 5, 11, 12, 13}:
        authentication.append("Enterprise")
    notes = []
    if security == "Open":
        notes.append("Xem xét OWE cho mạng khách hoặc WPA3 cho mạng cần xác thực.")
    if security == "WEP?":
        notes.append("Chỉ thấy bit Privacy. Kiểm tra cấu hình AP trước khi kết luận có WEP.")
    if wpa or (pairwise | group) & {1, 2, 5} or security == "WEP?":
        notes.append("Kiểm tra khả năng chuyển sang WPA2-CCMP hoặc WPA3 và loại bỏ WEP, TKIP.")
    if security == "WPA2/WPA3":
        notes.append("Đánh giá khả năng tương thích của thiết bị trước khi chuyển sang chỉ dùng SAE.")
    if pmf in ("disabled", "optional", "inconsistent") or ("WPA3" in security and pmf == "unknown"):
        notes.append("Đối chiếu PMF trên AP và thiết bị. Bật chế độ bắt buộc khi thiết bị hỗ trợ.")
    if security in ("RSN", "Unknown"):
        notes.append("Cần thêm Beacon hoặc Probe Response đầy đủ để xác định bộ bảo mật.")
    return {
        "security": security, "authentication": authentication, "ssid": _ssid(fields.get("wlan.ssid")), "pmf": pmf,
        "akm": [AKM.get(k, f"AKM {k}") for k in sorted(codes | legacy)],
        "ciphers": [CIPHER.get(k, f"Cipher {k}") for k in sorted(pairwise | group)],
        "pairwise": [CIPHER.get(k, f"Cipher {k}") for k in sorted(pairwise)],
        "group": [CIPHER.get(k, f"Cipher {k}") for k in sorted(group)],
        "recommendations": notes,
    }


def _readable(fields):
    if fields.get("_ws.malformed"):
        return False
    if any(fields.get(k) for k in ("ip.src", "ipv6.src", "arp.opcode")):
        return True
    stack = set((fields.get("frame.protocols") or "").split(":"))
    return bool(stack & {"llc", "ip", "ipv6", "arp", "eapol", "eth"})


def _same_frame(original, second):
    return bool(original.get("frame.number") and original["frame.number"] == second.get("frame.number")
                and all(not second.get(key) or original.get(key) == second[key]
                        for key in ("frame.time_epoch", "wlan.bssid", "wlan.ta", "wlan.ra")))


class WirelessAudit:
    def __init__(self, scope=None):
        scope = scope or {}
        self.scope = {key: (scope.get(key) or "").lower() or None for key in ("bssid", "device")}
        if any(value and not unicast(value) for value in self.scope.values()):
            raise ValueError("Phạm vi kiểm tra yêu cầu địa chỉ MAC unicast hợp lệ.")
        self._networks = {}
        self._wep_observed = set()
        self._limited = self._attempted = False
        self._wifi = self._data = self._protected = self._readable = 0
        self._decrypted = self._already = 0

    def feed(self, original_fields, decrypted_fields=None):
        f = original_fields
        kind = integer(f.get("wlan.fc.type"))
        if kind not in (0, 1, 2):
            return
        bssid = (f.get("wlan.bssid") or "").lower()
        if self.scope["bssid"] and self.scope["bssid"] != bssid:
            return
        device = self.scope["device"]
        subtype = integer(f.get("wlan.fc.subtype"))
        # AP advertisements are public management evidence for this BSSID.
        # They do not authorize a second pass for any other station.
        is_advertisement = kind == 0 and subtype in (5, 8)
        if device and not (is_advertisement and self.scope["bssid"]):
            ta, ra = ((f.get("wlan." + k) or "").lower() for k in ("ta", "ra"))
            if self.scope["bssid"]:
                if (ta, ra) not in ((device, bssid), (bssid, device)):
                    return
            elif device not in (ta, ra):
                return
        self._wifi += 1
        if kind == 0 and subtype in (5, 8) and unicast(bssid) and not f.get("_ws.malformed"):
            cap, length = integer(f.get("frame.cap_len")), integer(f.get("frame.len"))
            if cap is not None and length is not None and cap < length:
                return
            previous = self._networks.get(bssid)
            if not previous and len(self._networks) >= 32:
                self._limited = True
                return
            item = advertisement(f)
            if previous:
                item["ssid"] = item["ssid"] or previous["ssid"]
            item.update(bssid=bssid, advertisements=previous["advertisements"] + 1 if previous else 1,
                        last_frame=integer(f.get("frame.number")))
            self._networks[bssid] = item
        # Exclude null-data subtypes, which have no MSDU to inspect.
        if kind != 2 or (subtype is not None and subtype & 4):
            return
        self._data += 1
        protected = yes(f.get("wlan.fc.protected"))
        self._protected += int(protected)
        if protected and f.get("wlan.wep.iv") and unicast(bssid) and len(self._wep_observed) < 32:
            self._wep_observed.add(bssid)
        if _readable(f):
            self._readable += 1
            self._already += int(protected)
        elif protected and decrypted_fields is not None:
            self._attempted = True
            if _same_frame(f, decrypted_fields) and _readable(decrypted_fields):
                self._decrypted += 1
                self._readable += 1
                return True

    def summary(self):
        if not self._wifi:
            status, reason = "not_applicable", "Chưa thấy khung 802.11 trong phạm vi đã chọn."
        elif not self._protected:
            status, reason = "no_protected_data", "Chưa thấy khung dữ liệu có bit Protected trong phạm vi."
        elif self._already == self._protected:
            status, reason = "already_readable", "Đã thấy giao thức bên trong ngay ở lượt đọc ban đầu."
        elif not self._attempted:
            status, reason = "not_requested", "Chưa có kết quả đọc bổ sung cho khung được bảo vệ."
        elif not self._decrypted:
            status, reason = "unreadable", "Chưa xác nhận thêm giao thức bên trong ở cùng khung dữ liệu."
        elif self._decrypted + self._already < self._protected:
            status, reason = "partial", "Chỉ nhận diện thêm giao thức ở một phần khung được bảo vệ."
        else:
            status, reason = "decrypted", "Nhận diện được giao thức bên trong các khung được bảo vệ."
        networks = []
        for bssid, item in self._networks.items():
            if bssid in self._wep_observed and item["security"] == "WEP?":
                item = dict(item, security="WEP", recommendations=[
                    "Đã thấy trường WEP IV ở khung dữ liệu cùng BSSID. Đối chiếu AP và thay thế WEP.",
                ])
            networks.append(dict(item))
        return {
            "scope": dict(self.scope), "networks": networks, "limited": self._limited,
            "data_frames": self._data, "protected": self._protected, "readable": self._readable,
            "unreadable": self._data - self._readable, "decrypted": self._decrypted,
            "already_readable": self._already,
            "success_rate": self._decrypted / self._protected if self._protected else None,
            "status": status, "reason": reason,
        }
