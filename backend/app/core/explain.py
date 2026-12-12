"""Exact per-packet explanations via LightGBM's TreeSHAP contributions.

`booster.predict(pred_contrib=True)` returns the Shapley value of every feature
for every class, plus the base value. They are *exact* (tree-ensemble Shapley
values, Lundberg et al. 2020), not a surrogate or a sampling approximation, and
they satisfy sum(contributions) + base == raw margin for the explained class.
Values live in log-odds (margin) space, never in probability space; this module
never renames them "probability" or "certainty".
"""

from functools import lru_cache

from .awid_mapping import feature_mapping

VERSION = "tree-shap-v1"
TOP_FEATURES = 8
MAX_EXPLAINED_ROWS = 24

# Human-readable meaning for the fields that dominate this model. Labels are
# descriptive re-statements of the publisher's AWID field name, not new claims
# about what the classifier "detects".
FRIENDLY = {
    "frame.len": ("Kích thước khung (byte)", "frame"),
    "frame.cap_len": ("Độ dài phần bắt được", "frame"),
    "frame.encap_type": ("Kiểu đóng gói (radiotap)", "frame"),
    "frame.time_delta": ("Khoảng cách thời gian khung", "timing"),
    "frame.time_relative": ("Thời gian tương đối", "timing"),
    "wlan.fc.type_subtype": ("Loại khung 802.11 (type/subtype)", "control"),
    "wlan.fc.type": ("Nhóm khung (management/control/data)", "control"),
    "wlan.fc.subtype": ("Subtype khung", "control"),
    "wlan.fc.retry": ("Cờ truyền lại (retry)", "control"),
    "wlan.fc.pwrmgt": ("Cờ tiết kiệm điện (power management)", "control"),
    "wlan.fc.protected": ("Cờ mã hoá (protected)", "security"),
    "wlan.fc.moredata": ("Cờ còn dữ liệu (more data)", "control"),
    "wlan.fc.ds": ("Cờ phân phối hệ thống (DS)", "control"),
    "wlan.duration": ("Trường duration", "control"),
    "wlan.seq": ("Số thứ tự khung (sequence)", "control"),
    "wlan.frag": ("Số mảnh (fragment)", "control"),
    "wlan.fc.frag": ("Số mảnh (fragment)", "control"),
    "radiotap.datarate": ("Tốc độ dữ liệu (radiotap)", "radio"),
    "radiotap.dbm_antsignal": ("Cường độ tín hiệu anten (dBm)", "radio"),
    "radiotap.channel.type.cck": ("Kênh dùng điều chế CCK", "radio"),
    "radiotap.channel.type.ofdm": ("Kênh dùng điều chế OFDM", "radio"),
    "radiotap.channel.freq": ("Tần số radiotap", "radio"),
    "radiotap.length": ("Độ dài header radiotap", "radio"),
    "radiotap.mactime": ("Bộ đếm MAC phần cứng", "timing"),
    "radiotap.rxflags": ("Cờ nhận của radio", "radio"),
    "radiotap.present.tsft": ("Cờ TSFT", "radio"),
    "radiotap.antenna": ("Chỉ số anten", "radio"),
    "radiotap.flags": ("Cờ radiotap", "radio"),
    "wlan_radio.data_rate": ("Tốc độ dữ liệu", "radio"),
    "wlan_radio.signal_dbm": ("Cường độ tín hiệu (dBm)", "radio"),
    "wlan_radio.frequency": ("Tần số kênh", "radio"),
    "wlan_radio.channel": ("Số kênh", "radio"),
    "wlan_radio.phy": ("Lớp vật lý", "radio"),
    "wlan_mgt.fixed.beacon": ("Chu kỳ beacon", "management"),
    "wlan_mgt.fixed.timestamp": ("TSF timestamp của AP", "management"),
    "wlan_mgt.fixed.capabilities.privacy": ("Cờ bảo mật (privacy)", "security"),
    "wlan_mgt.fixed.capabilities.ess": ("Cờ ESS", "management"),
    "wlan_mgt.fixed.capabilities.ibss": ("Cờ IBSS", "management"),
    "wlan_mgt.fixed.aid": ("AID của client", "management"),
    "wlan_mgt.fixed.status_code": ("Status code", "management"),
    "wlan_mgt.fixed.reason_code": ("Reason code (deauth/disassoc)", "management"),
    "wlan_mgt.fixed.auth.alg": ("Thuật toán xác thực", "security"),
    "wlan_mgt.fixed.auth_seq": ("Bước xác thực", "security"),
    "wlan_mgt.fixed.category_code": ("Action category", "management"),
    "wlan_mgt.rsn.version": ("Phiên bản RSN", "security"),
    "wlan_mgt.rsn.akms.count": ("Số AKM", "security"),
    "wlan_mgt.rsn.pcs.count": ("Số pairwise cipher", "security"),
    "wlan_mgt.rsn.gcs.type": ("Group cipher", "security"),
    "wlan_mgt.rsn.capabilities.preauth": ("RSN pre-auth", "security"),
    "wlan_mgt.rsn.capabilities.mfpr": ("RSN MFP required", "security"),
    "wlan_mgt.rsn.capabilities.peerkey": ("RSN peer key", "security"),
    "wlan.wep.iv": ("WEP IV", "security"),
    "wlan.wep.icv": ("WEP ICV", "security"),
    "wlan.wep.key": ("WEP key index", "security"),
    "wlan.tkip.extiv": ("TKIP extended IV", "security"),
    "wlan.ccmp.extiv": ("CCMP extended IV", "security"),
    "wlan.qos.tid": ("QoS TID", "qos"),
    "wlan.qos.priority": ("QoS priority", "qos"),
    "wlan.qos.ack": ("QoS ack policy", "qos"),
    "wlan.ba.control.ackpolicy": ("Block-ack policy", "qos"),
    "data.len": ("Độ dài payload", "payload"),
    "data.data": ("Payload dữ liệu", "payload"),
    "llc": ("Header LLC", "payload"),
    "ip.len": ("Độ dài IP", "payload"),
    "ip.proto": ("Giao thức IP", "payload"),
    "ip.ttl": ("TTL IP", "payload"),
    "tcp.srcport": ("Cổng nguồn TCP", "payload"),
    "tcp.dstport": ("Cổng đích TCP", "payload"),
    "udp.srcport": ("Cổng nguồn UDP", "payload"),
    "udp.dstport": ("Cổng đích UDP", "payload"),
    "arp.opcode": ("ARP opcode", "payload"),
}

FAMILY_LABELS = {
    "frame": "Khung / đóng gói",
    "timing": "Thời gian",
    "control": "Điều khiển 802.11",
    "radio": "Vô tuyến / radiotap",
    "management": "Quản lý mạng",
    "security": "Bảo mật",
    "qos": "Chất lượng dịch vụ",
    "payload": "Payload mạng trên",
    "other": "Khác",
}


@lru_cache(maxsize=1)
def _field_by_feature() -> dict:
    """Model feature name -> published AWID definition (index-verified)."""
    import joblib

    from file_manager import FEATURES_PATH

    from .feature_schema import FeatureSchema

    schema = FeatureSchema.from_artifact(joblib.load(FEATURES_PATH))
    return {entry["feature"]: entry for entry in feature_mapping(schema)}


def describe(feature: str) -> dict:
    """Semantic label for a positional model feature. Never invents a meaning."""
    entry = _field_by_feature().get(feature)
    field = entry["awid_field"] if entry else None
    friendly, family = FRIENDLY.get(field, (None, "other")) if field else (None, "other")
    return {
        "feature": feature,
        "awid_field": field,
        "label": friendly or field or feature,
        "family": family,
        "family_label": FAMILY_LABELS[family],
    }


def summarise(values, features, *, top_k: int = TOP_FEATURES) -> list[dict]:
    """Rank |contribution| across the model's own feature order.

    `values` must be the Shapley vector for exactly one explained class of one
    row; the caller guarantees the ordering matches `features`.
    """
    ranked = sorted(range(len(values)), key=lambda index: -abs(float(values[index])))[:top_k]
    result = []
    for index in ranked:
        contribution = float(values[index])
        result.append({
            **describe(features[index]),
            "contribution": contribution,
            "direction": "increase" if contribution > 0 else "decrease",
            "magnitude": abs(contribution),
        })
    return result


def family_totals(values, features) -> list[dict]:
    """Group signed contributions by semantic family, largest absolute first."""
    totals = {}
    for index, value in enumerate(values):
        family = describe(features[index])["family"]
        totals[family] = totals.get(family, 0.0) + float(value)
    return sorted(
        ({"family": family, "family_label": FAMILY_LABELS[family], "contribution": value,
          "magnitude": abs(value)} for family, value in totals.items()),
        key=lambda item: -item["magnitude"],
    )
