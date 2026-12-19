"""Exact LightGBM TreeSHAP in raw margins for offline summaries and row inspection."""

from functools import lru_cache

import numpy as np
import pandas as pd

from file_manager import ID_TO_LABEL

from .awid_mapping import feature_mapping
from .errors import PredictionError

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

DERIVED_GLOSSARY = {
    "d_ta_mcast": "Địa chỉ phát là multicast",
    "d_ta_local": "Địa chỉ phát được gán cục bộ (MAC ảo hoặc giả)",
    "d_ra_mcast": "Địa chỉ nhận là multicast",
    "d_ra_local": "Địa chỉ nhận được gán cục bộ",
    "d_da_mcast": "Địa chỉ đích là multicast",
    "d_sa_local": "Địa chỉ nguồn được gán cục bộ",
    "d_ta_eq_bssid": "Khung phát từ chính BSSID của AP",
    "d_sa_eq_ta": "Địa chỉ nguồn trùng địa chỉ phát",
}

DERIVED_FRIENDLY = {
    "d_ta_mcast": ("Địa chỉ phát multicast", "identity"),
    "d_ta_local": ("Địa chỉ phát cục bộ", "identity"),
    "d_ra_mcast": ("Địa chỉ nhận multicast", "identity"),
    "d_ra_local": ("Địa chỉ nhận cục bộ", "identity"),
    "d_da_mcast": ("Địa chỉ đích multicast", "identity"),
    "d_sa_local": ("Địa chỉ nguồn cục bộ", "identity"),
    "d_ta_eq_bssid": ("Phát từ chính AP", "identity"),
    "d_sa_eq_ta": ("Nguồn trùng địa chỉ phát", "identity"),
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
    "identity": "Định danh khung",
}


@lru_cache(maxsize=1)
def _descriptions(schema):
    """Use the feature order already validated against the in-memory booster."""
    result = []
    for field in feature_mapping(schema):
        name = field["awid_field"]
        label, family = FRIENDLY.get(name) or DERIVED_FRIENDLY.get(name, (name, "other"))
        result.append(
            {
                "feature": field["feature"],
                "awid_field": name,
                "label": label,
                "family": family,
                "family_label": FAMILY_LABELS[family],
            }
        )
    return tuple(result)


def summarise(values, features, *, top_k: int = TOP_FEATURES) -> list[dict]:
    """Rank |contribution| across the model's own feature order.

    `values` must be the Shapley vector for exactly one explained class of one
    row; the caller guarantees the ordering matches `features`.
    """
    ranked = sorted(range(len(values)), key=lambda index: -abs(float(values[index])))[:top_k]
    result = []
    for index in ranked:
        contribution = float(values[index])
        result.append(
            {
                **features[index],
                "contribution": contribution,
                "direction": "increase" if contribution > 0 else "decrease",
                "magnitude": abs(contribution),
            }
        )
    return result


def family_totals(values, features) -> list[dict]:
    """Group signed contributions by semantic family, largest absolute first."""
    totals = {}
    for index, value in enumerate(values):
        family = features[index]["family"]
        totals[family] = totals.get(family, 0.0) + float(value)
    return sorted(
        (
            {
                "family": family,
                "family_label": FAMILY_LABELS[family],
                "contribution": value,
                "magnitude": abs(value),
            }
            for family, value in totals.items()
        ),
        key=lambda item: -item["magnitude"],
    )


GLOSSARY = {
    "frame.len": "Độ dài khung gốc (byte)",
    "frame.cap_len": "Số byte đã thu của khung",
    "radiotap.length": "Độ dài tiêu đề Radiotap (byte)",
    "radiotap.datarate": "Tốc độ truyền dữ liệu (Mb/s)",
    "radiotap.channel.freq": "Tần số kênh thu (MHz)",
    "radiotap.channel.type.cck": "Kênh dùng điều chế CCK",
    "radiotap.channel.type.ofdm": "Kênh dùng điều chế OFDM",
    "radiotap.dbm_antsignal": "Mức tín hiệu tại ăng-ten thu (dBm)",
    "wlan.fc.type_subtype": "Mã kết hợp loại và phân loại khung",
    "wlan.fc.type": "Loại khung quản lý, điều khiển hoặc dữ liệu",
    "wlan.fc.subtype": "Phân loại con trong loại khung",
    "wlan.fc.ds": "Hướng truyền qua hệ thống phân phối",
    "wlan.fc.frag": "Còn mảnh tiếp theo",
    "wlan.fc.retry": "Cờ truyền lại khung",
    "wlan.fc.pwrmgt": "Trạng thái quản lý nguồn",
    "wlan.fc.moredata": "Còn dữ liệu chờ gửi",
    "wlan.fc.protected": "Cờ khung được bảo vệ",
    "wlan.frag": "Số thứ tự mảnh trong khung",
    "wlan.ba.control.ackpolicy": "Chính sách xác nhận theo khối",
    "wlan.wep.key": "Chỉ số khóa WEP",
    "wlan.tkip.extiv": "Vector khởi tạo mở rộng TKIP",
    "wlan.ccmp.extiv": "Vector khởi tạo mở rộng CCMP",
    "wlan.qos.tid": "Mã luồng lưu lượng QoS",
    "wlan.qos.priority": "Độ ưu tiên lưu lượng QoS",
    "wlan.qos.ack": "Chính sách xác nhận QoS",
    "data.len": "Độ dài phần dữ liệu (byte)",
}
for prefix, entries in {
    "radiotap.present.": {
        "tsft": "dấu thời gian TSFT",
        "flags": "các cờ",
        "channel": "kênh",
        "dbm_antsignal": "tín hiệu dBm",
        "antenna": "ăng-ten",
        "rxflags": "cờ nhận",
    },
    "wlan_mgt.fixed.capabilities.": {
        "ess": "mạng hạ tầng ESS",
        "ibss": "mạng ngang hàng IBSS",
        "cfpoll.ap": "thăm dò không tranh chấp tại AP",
        "privacy": "yêu cầu bảo mật",
        "preamble": "tiền tố ngắn",
        "pbcc": "mã hóa kênh PBCC",
        "agility": "đổi tần số",
        "spec_man": "quản lý phổ",
        "short_slot_time": "khe thời gian ngắn",
        "apsd": "tiết kiệm điện tự động",
        "radio_measurement": "đo vô tuyến",
        "dsss_ofdm": "DSSS và OFDM",
        "del_blk_ack": "xác nhận khối trễ",
        "imm_blk_ack": "xác nhận khối tức thời",
    },
    "wlan_mgt.": {
        "fixed.listen_ival": "Chu kỳ thức nghe tính theo beacon",
        "fixed.status_code": "Mã trạng thái phản hồi",
        "fixed.beacon": "Khoảng phát beacon (TU)",
        "fixed.aid": "Mã liên kết trạm",
        "fixed.reason_code": "Mã lý do của bản tin quản lý",
        "fixed.auth.alg": "Thuật toán xác thực",
        "fixed.auth_seq": "Thứ tự giao dịch xác thực",
        "fixed.category_code": "Nhóm hành động quản lý",
        "fixed.chanwidth": "Độ rộng kênh công bố",
        "fixed.sequence": "Số thứ tự trường quản lý",
        "ds.current_channel": "Kênh trong tham số DS",
        "tim.dtim_count": "Số beacon đến DTIM",
        "tim.dtim_period": "Chu kỳ DTIM theo beacon",
        "tim.bmapctl.multicast": "Cờ lưu lượng nhóm chờ gửi",
        "tim.bmapctl.offset": "Độ lệch bản đồ TIM",
        "country_info.environment": "Mã môi trường hoạt động",
        "rsn.version": "Phiên bản thông tin bảo mật RSN",
        "rsn.gcs.type": "Loại mã hóa nhóm",
        "rsn.pcs.count": "Số bộ mã hóa cặp",
        "rsn.akms.count": "Số bộ xác thực và quản lý khóa",
        "rsn.capabilities.preauth": "Hỗ trợ tiền xác thực",
        "rsn.capabilities.no_pairwise": "Không dùng khóa cặp",
        "rsn.capabilities.ptksa_replay_counter": "Mã bộ đếm chống phát lại khóa cặp",
        "rsn.capabilities.gtksa_replay_counter": "Mã bộ đếm chống phát lại khóa nhóm",
        "rsn.capabilities.mfpr": "Bắt buộc bảo vệ khung quản lý (PMF)",
        "rsn.capabilities.mfpc": "Hỗ trợ bảo vệ khung quản lý (PMF)",
        "rsn.capabilities.peerkey": "Hỗ trợ khóa ngang hàng",
        "tcprep.trsmt_pow": "Công suất phát báo cáo (dBm)",
        "tcprep.link_mrg": "Biên liên kết báo cáo (dB)",
    },
}.items():
    qualifier = (
        "Radiotap có trường "
        if prefix.endswith("present.")
        else ("Khả năng công bố · " if prefix.endswith("capabilities.") else "")
    )
    GLOSSARY.update({prefix + k: qualifier + v for k, v in entries.items()})


def explain_predictions(engine, inference, positions):
    """Explain only selected winners, using the exact inputs and scores already produced."""
    schema = engine.schema
    features = _descriptions(schema)
    matrix = np.frombuffer(inference.vectors, dtype="<f4").reshape(inference.total_samples, len(features))
    frame = pd.DataFrame(matrix[positions], columns=schema.names)
    with engine._predict_lock:
        contributions = engine._model.booster_.predict(
            frame, pred_contrib=True, num_threads=engine.config.cpu_threads, validate_features=True
        )
    classes = engine._class_ids
    width = len(features) + 1
    if contributions.shape != (len(positions), width * len(classes)) or not np.isfinite(contributions).all():
        raise PredictionError("Unexpected TreeSHAP contributions for the selected samples")
    blocks = contributions.reshape(len(positions), len(classes), width)
    rows = []
    for position, by_class in zip(positions, blocks, strict=True):
        prediction = inference.predictions[position]
        block = by_class[classes.index(prediction.class_id)]
        values, base = block[:-1], float(block[-1])
        rows.append(
            {
                "class_id": prediction.class_id,
                "predicted_label": prediction.predicted_label,
                "prediction_score": prediction.prediction_score,
                "available_features": prediction.available_features,
                "base_value": base,
                "raw_margin": float(base + values.sum()),
                "features": summarise(values, features),
                "families": family_totals(values, features),
            }
        )
    return rows


def explain_row(booster, schema, classes, threads, vector, scores):
    values = np.frombuffer(vector, dtype="<f4")
    if len(values) != len(schema.names) or not np.isfinite(values).any() or np.isinf(values).any():
        raise PredictionError("Đầu vào giải thích không hợp lệ.")
    frame = pd.DataFrame([values], columns=schema.names)
    options = dict(num_threads=threads, validate_features=True)
    raw = np.asarray(booster.predict(frame, raw_score=True, **options))
    contributions = np.asarray(booster.predict(frame, pred_contrib=True, **options))
    width = len(values) + 1
    if raw.shape != (1, len(classes)) or contributions.shape != (1, width * len(classes)):
        raise PredictionError("Sai kích thước đầu ra đa lớp.")
    blocks = contributions.reshape(len(classes), width)
    actual = np.exp(raw[0] - raw.max())
    expected = [scores[ID_TO_LABEL[i]] for i in classes]
    if (
        not np.isfinite(blocks).all()
        or not np.isfinite(raw).all()
        or not np.allclose(blocks.sum(axis=1), raw[0], atol=1e-7, rtol=1e-8)
        or not np.allclose(actual / actual.sum(), expected, atol=1e-9, rtol=1e-8)
    ):
        raise PredictionError("Điểm thô, tổng đóng góp hoặc điểm lưu không khớp.")
    features = [
        {
            "name": m["feature"],
            "field": m["awid_field"],
            "tshark": m["tshark_field"],
            "meaning": GLOSSARY.get(m["awid_field"]) or DERIVED_GLOSSARY.get(m["awid_field"], m["awid_field"]),
            "value": None if np.isnan(v) else float(v),
        }
        for m, v in zip(feature_mapping(schema), values)
    ]
    return {
        "features": features,
        "classes": {
            ID_TO_LABEL[c]: {
                "base": float(blocks[i, -1]),
                "raw": float(raw[0, i]),
                "contributions": blocks[i, :-1].tolist(),
            }
            for i, c in enumerate(classes)
        },
    }
