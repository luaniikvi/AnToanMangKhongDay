"""Passive identity rules over beacon/probe-response advertisements.

The classifier cannot see impersonation on clean features (recall 0.07) because
AWID's impersonation class is separable only by the receiving radio's RSSI, not
by anything in the frame. Address relationships are the part that transfers, so
they are checked here deterministically instead of being asked of the model.

Every rule is a single falsifiable statement about two observed
advertisements. Nothing is inferred from silence, from a missing field, or from
one frame alone; each finding names the frames that produced it.
"""

from collections import OrderedDict
import json
from hashlib import sha256

VERSION = "identity-rules-v1"

# Bounded so a capture with a spoofed-address flood cannot grow memory. The
# counters report what was dropped instead of silently forgetting it.
MAX_BSSIDS = 4096
MAX_SSIDS = 2048
MAX_FINDINGS = 256

# Only advertisements that claim to carry a network. Probe requests state a
# desired SSID and say nothing about who owns it.
ADVERT_SUBTYPES = ("5", "8")  # probe response, beacon


def _security_parts(text):
    """Parse the projected 'Label=value · Label=value' security string."""
    parts = {}
    for token in (text or "").split(" · "):
        if "=" in token:
            key, value = token.split("=", 1)
            parts[key.strip()] = value.strip()
    return parts


# A rank, not a boolean: "Privacy=1" alone is WEP, which is weaker than WPA2.
# A boolean would call WEP and WPA2 equally protected and miss the downgrade
# that matters most — an attacker advertising WEP under a WPA2 network's name.
OPEN, WEP, WPA2 = 0, 1, 2


def _strength(parts):
    if "RSN" in parts:
        return WPA2
    if parts.get("Privacy") in ("1", "True"):
        return WEP
    return OPEN


def _downgrade(before, after):
    return _strength(_security_parts(before)) > _strength(_security_parts(after))


def _oui(address):
    """First three octets, the vendor part of a BSSID."""
    parts = address.split(":")
    return ":".join(parts[:3]) if len(parts) == 6 else ""


def _same_vendor(left, right):
    """True when two BSSIDs share a vendor OUI.

    Consumer APs publish several virtual BSSIDs per radio, all under one OUI and
    often the same channel. Flagging that pattern would fire on every
    multi-SSID router, so a shared OUI means "same vendor", not "same attacker".
    """
    return _oui(left) == _oui(right) != ""


def _finding(rule, bssid, ssid, reason, severity, expected, evidence, source_row):
    digest = sha256(json.dumps([rule, bssid, ssid, expected], sort_keys=True).encode()).hexdigest()[:16]
    return {
        "id": digest,
        "rule": rule,
        "class_id": 2,
        "predicted_label": "impersonation",
        "origin": "rule_based",
        "reason": reason,
        "severity": severity,
        "expected": expected,
        "evidence": evidence,
        "bssid": bssid,
        "ssid": ssid,
        "source_row": source_row,
        "verification": "Cần xác minh",
    }


class IdentityRules:
    """One instance per analysis run. Feed projected frames in source order."""

    def __init__(self):
        # OrderedDict gives bounded FIFO eviction; insertion order is observation order.
        self._bssids = OrderedDict()
        self._ssids = OrderedDict()
        self._findings = []
        self._seen = set()
        self._counters = {
            "frames_considered": 0,
            "advertisements": 0,
            "ignored_non_advertisement": 0,
            "ignored_missing_identity": 0,
            "bssids_dropped": 0,
            "ssids_dropped": 0,
            "findings": 0,
        }

    def feed(self, frame, source_row):
        """Consider one projected frame. Returns findings created by this frame."""
        self._counters["frames_considered"] += 1
        if frame.get("wlan.fc.type") != "0" or frame.get("wlan.fc.subtype") not in ADVERT_SUBTYPES:
            self._counters["ignored_non_advertisement"] += 1
            return []
        if frame.get("wlan.fixed.capabilities.ess") not in ("1", "True"):
            self._counters["ignored_non_advertisement"] += 1
            return []
        bssid = (frame.get("wlan.bssid") or "").lower()
        if not bssid:
            self._counters["ignored_missing_identity"] += 1
            return []
        self._counters["advertisements"] += 1
        ssid = frame.get("wlan.ssid")
        if ssid is not None:
            ssid = ssid[:32]
        channel = frame.get("wlan.ds.current_channel") or frame.get("wlan_radio.channel")
        security = frame.get("_security") or ""
        return self._observe(bssid, ssid, channel, security, source_row, frame)

    def _bssid_state(self, bssid):
        state = self._bssids.get(bssid)
        if state is None:
            if len(self._bssids) >= MAX_BSSIDS:
                self._bssids.popitem(last=False)
                self._counters["bssids_dropped"] += 1
            state = {"ssids": OrderedDict(), "channel": None, "security": None, "first_row": None}
            self._bssids[bssid] = state
        return state

    def _ssid_state(self, ssid):
        state = self._ssids.get(ssid)
        if state is None:
            if len(self._ssids) >= MAX_SSIDS:
                self._ssids.popitem(last=False)
                self._counters["ssids_dropped"] += 1
            state = {"bssids": OrderedDict(), "security": None, "security_bssid": None}
            self._ssids[ssid] = state
        return state

    def _record(self, finding):
        if finding["id"] in self._seen:
            return None
        if len(self._findings) >= MAX_FINDINGS:
            return None
        self._seen.add(finding["id"])
        self._findings.append(finding)
        self._counters["findings"] += 1
        return finding

    def _observe(self, bssid, ssid, channel, security, source_row, frame):
        created = []
        state = self._bssid_state(bssid)
        if state["first_row"] is None:
            state["first_row"] = source_row
        evidence_base = {
            "bssid": bssid,
            "ssid": ssid,
            "channel": channel,
            "security": security,
            "source_row": source_row,
        }

        if ssid:
            previous_channel = state["channel"]
            previous_security = state["security"]
            if previous_channel and channel and previous_channel != channel:
                finding = _finding(
                    "BSSID_CHANNEL_MOVED", bssid, ssid,
                    "Cùng BSSID quảng bá trên kênh khác với lần quan sát trước",
                    "low", str(previous_channel),
                    {**evidence_base, "previously": previous_channel}, source_row,
                )
                if (result := self._record(finding)):
                    created.append(result)
            # An empty string means the frame carried no security fields at all,
            # which is unobserved, not open. Only compare observed configurations.
            if previous_security and security and previous_security != security:
                downgrade = _downgrade(previous_security, security)
                finding = _finding(
                    "BSSID_SECURITY_CHANGED", bssid, ssid,
                    "Cùng BSSID công bố cấu hình bảo mật khác với lần quan sát trước",
                    "high" if downgrade else "medium", previous_security,
                    {**evidence_base, "previously": previous_security,
                     "security_downgrade": downgrade},
                    source_row,
                )
                if (result := self._record(finding)):
                    created.append(result)
            if previous_channel is None:
                state["channel"] = channel
            if previous_security is None:
                state["security"] = security
            if ssid not in state["ssids"]:
                state["ssids"][ssid] = source_row
                if len(state["ssids"]) > 1:
                    others = [name for name in state["ssids"] if name != ssid]
                    finding = _finding(
                        "BSSID_MULTIPLE_SSIDS", bssid, ssid,
                        "Một BSSID quảng bá nhiều SSID khác nhau",
                        "medium", others[0],
                        {**evidence_base, "previously": others[0],
                         "note": "AP nhiều BSSID ảo hợp lệ cũng làm điều này; cần đối chiếu cấu hình."},
                        source_row,
                    )
                    if (result := self._record(finding)):
                        created.append(result)

            owners = self._ssid_state(ssid)
            if bssid not in owners["bssids"]:
                other = next((name for name in owners["bssids"] if name != bssid), None)
                owners["bssids"][bssid] = source_row
                if other is not None:
                    other_channel = self._bssids.get(other, {}).get("channel")
                    # Same SSID on another channel is a dual-band or mesh radio;
                    # same SSID on the same channel from another vendor is the
                    # shape of an evil twin. Anything else is not asserted.
                    same_channel = bool(channel and other_channel and channel == other_channel)
                    if same_channel and not _same_vendor(bssid, other):
                        finding = _finding(
                            "SSID_TWIN_SAME_CHANNEL", bssid, ssid,
                            "Cùng SSID quảng bá trên cùng kênh bởi BSSID khác nhà sản xuất",
                            "high", other,
                            {**evidence_base, "previously": other,
                             "previous_channel": other_channel,
                             "previous_oui": _oui(other),
                             "bssid_locally_administered": bool(int(bssid[:2], 16) & 0x02)},
                            source_row,
                        )
                        if (result := self._record(finding)):
                            created.append(result)
            if owners["security"] is None and security:
                owners["security"] = security
                owners["security_bssid"] = bssid
            elif (security and owners["security_bssid"] and owners["security_bssid"] != bssid
                  and security != owners["security"]):
                downgrade = _downgrade(owners["security"], security)
                severity = "high" if downgrade else "medium"
                finding = _finding(
                    "SSID_SECURITY_DIFFERS", bssid, ssid,
                    "Hai BSSID quảng bá cùng SSID với cấu hình bảo mật khác nhau",
                    severity, owners["security"],
                    {**evidence_base, "previously": owners["security"],
                     "previous_bssid": owners["security_bssid"],
                     "same_vendor": _same_vendor(bssid, owners["security_bssid"]),
                     "security_downgrade": downgrade}, source_row,
                )
                if (result := self._record(finding)):
                    created.append(result)
        return created

    def snapshot(self):
        return {
            "version": VERSION,
            "counters": dict(self._counters),
            "findings": list(self._findings),
            "limits": {"max_bssids": MAX_BSSIDS, "max_ssids": MAX_SSIDS, "max_findings": MAX_FINDINGS},
            "semantics": "Deterministic address-relationship check; not a confirmed attack",
        }
