"""On-demand explanation of single packets using the loaded model.

Explanations are deliberately *not* produced for every streamed packet: TreeSHAP
costs ~100x a plain `predict_proba` call, so the API explains a bounded window of
real rows that the caller already analysed, on request.
"""

from dataclasses import dataclass

import numpy as np
import pandas as pd

from file_manager import ID_TO_LABEL

from . import explain
from .awid_mapping import feature_mapping
from .errors import InputValidationError, PredictionError


@dataclass(frozen=True, slots=True)
class ExplainedRow:
    index: int
    class_id: int
    predicted_label: str
    prediction_score: float
    base_value: float
    raw_margin: float
    features: tuple[dict, ...]
    families: tuple[dict, ...]
    available_features: int

    def to_dict(self) -> dict:
        return {
            "index": self.index, "class_id": self.class_id, "predicted_label": self.predicted_label,
            "prediction_score": self.prediction_score, "base_value": self.base_value,
            "raw_margin": self.raw_margin, "available_features": self.available_features,
            "features": list(self.features), "families": list(self.families),
        }


def _as_shap_matrix(values: np.ndarray, rows: int, parts: int) -> np.ndarray:
    """Normalise LightGBM's ragged/legacy contribution payload to (rows, parts)."""
    flat = np.asarray(values, dtype=np.float64)
    if flat.ndim != 2:
        raise PredictionError("Unexpected contribution tensor rank from the model")
    if flat.shape == (rows, parts):
        return flat
    if flat.shape[0] % rows == 0 and flat.shape[1] == parts:
        return flat.reshape(-1, parts)
    if flat.shape[1] % rows == 0:
        return flat.reshape(rows, -1)[:, :parts]
    raise PredictionError("Contribution payload does not match the explained row count")


def explain_features(engine, frame: pd.DataFrame, *, limit: int = explain.MAX_EXPLAINED_ROWS) -> dict:
    """Explain up to `limit` real rows of an already-prepared feature frame.

    The frame must contain exactly the model's feature columns; it is the same
    frame shape the inference path produces, so no second validator is needed.
    """
    if not isinstance(frame, pd.DataFrame) or frame.empty:
        raise InputValidationError("Explanations require a non-empty feature frame")
    if len(frame) > limit:
        frame = frame.iloc[:limit]
    engine.load()
    schema = engine.schema
    if tuple(frame.columns) != schema.names:
        raise InputValidationError("Explanation input must use the model's exact feature order")
    model = engine._model
    features = list(schema.names)
    parts = len(features) + 1  # + base value
    classes = len(engine._class_ids)
    with engine._predict_lock:
        try:
            probabilities = np.asarray(model.predict_proba(frame, num_threads=engine.config.cpu_threads),
                                       dtype=np.float64)
            contributions = model.booster_.predict(frame, pred_contrib=True,
                                                  num_threads=engine.config.cpu_threads)
        except Exception as exc:  # model/runtime failure must not fabricate a result
            raise PredictionError(f"Explanation failed: {exc}") from exc
    matrix = _as_shap_matrix(contributions, len(frame), classes * parts)
    if probabilities.shape != (len(frame), classes):
        raise PredictionError("Model returned invalid probability dimensions during explanation")
    observed = frame.notna().sum(axis=1).to_numpy()
    rows = []
    for position in range(len(frame)):
        scores = probabilities[position]
        winner = int(np.argmax(scores))
        class_id = engine._class_ids[winner]
        block = matrix[position, winner * parts:(winner + 1) * parts]
        values, base = block[:len(features)], float(block[-1])
        available = int(observed[position])
        rows.append(ExplainedRow(
            index=position, class_id=class_id, predicted_label=ID_TO_LABEL[class_id],
            prediction_score=float(scores[winner]), base_value=base,
            raw_margin=float(base + values.sum()), available_features=available,
            features=tuple(explain.summarise(values, features)),
            families=tuple(explain.family_totals(values, features)),
        ))
    return {"version": explain.VERSION, "method": "exact_tree_shap", "explained_rows": len(rows),
            "feature_count": len(features), "top_features": explain.TOP_FEATURES,
            "units": "log-odds margin (not probability)", "rows": [row.to_dict() for row in rows]}


GLOSSARY = {
    'frame.len': 'Độ dài khung gốc (byte)',
    'frame.cap_len': 'Số byte đã thu của khung',
    'radiotap.length': 'Độ dài tiêu đề Radiotap (byte)',
    'radiotap.datarate': 'Tốc độ truyền dữ liệu (Mb/s)',
    'radiotap.channel.freq': 'Tần số kênh thu (MHz)',
    'radiotap.channel.type.cck': 'Kênh dùng điều chế CCK',
    'radiotap.channel.type.ofdm': 'Kênh dùng điều chế OFDM',
    'radiotap.dbm_antsignal': 'Mức tín hiệu tại ăng-ten thu (dBm)',
    'wlan.fc.type_subtype': 'Mã kết hợp loại và phân loại khung',
    'wlan.fc.type': 'Loại khung quản lý, điều khiển hoặc dữ liệu',
    'wlan.fc.subtype': 'Phân loại con trong loại khung',
    'wlan.fc.ds': 'Hướng truyền qua hệ thống phân phối',
    'wlan.fc.frag': 'Còn mảnh tiếp theo',
    'wlan.fc.retry': 'Cờ truyền lại khung',
    'wlan.fc.pwrmgt': 'Trạng thái quản lý nguồn',
    'wlan.fc.moredata': 'Còn dữ liệu chờ gửi',
    'wlan.fc.protected': 'Cờ khung được bảo vệ',
    'wlan.frag': 'Số thứ tự mảnh trong khung',
    'wlan.ba.control.ackpolicy': 'Chính sách xác nhận theo khối',
    'wlan.wep.key': 'Chỉ số khóa WEP',
    'wlan.tkip.extiv': 'Vector khởi tạo mở rộng TKIP',
    'wlan.ccmp.extiv': 'Vector khởi tạo mở rộng CCMP',
    'wlan.qos.tid': 'Mã luồng lưu lượng QoS',
    'wlan.qos.priority': 'Độ ưu tiên lưu lượng QoS',
    'wlan.qos.ack': 'Chính sách xác nhận QoS',
    'data.len': 'Độ dài phần dữ liệu (byte)',
}
for prefix, entries in {
    'radiotap.present.': {
        'tsft':'dấu thời gian TSFT', 'flags':'các cờ', 'channel':'kênh',
        'dbm_antsignal':'tín hiệu dBm', 'antenna':'ăng-ten', 'rxflags':'cờ nhận'},
    'wlan_mgt.fixed.capabilities.': {
        'ess':'mạng hạ tầng ESS', 'ibss':'mạng ngang hàng IBSS', 'cfpoll.ap':'thăm dò không tranh chấp tại AP',
        'privacy':'yêu cầu bảo mật', 'preamble':'tiền tố ngắn', 'pbcc':'mã hóa kênh PBCC',
        'agility':'đổi tần số', 'spec_man':'quản lý phổ', 'short_slot_time':'khe thời gian ngắn',
        'apsd':'tiết kiệm điện tự động', 'radio_measurement':'đo vô tuyến', 'dsss_ofdm':'DSSS và OFDM',
        'del_blk_ack':'xác nhận khối trễ', 'imm_blk_ack':'xác nhận khối tức thời'},
    'wlan_mgt.': {
        'fixed.listen_ival':'Chu kỳ thức nghe tính theo beacon', 'fixed.status_code':'Mã trạng thái phản hồi',
        'fixed.beacon':'Khoảng phát beacon (TU)', 'fixed.aid':'Mã liên kết trạm',
        'fixed.reason_code':'Mã lý do của bản tin quản lý', 'fixed.auth.alg':'Thuật toán xác thực',
        'fixed.auth_seq':'Thứ tự giao dịch xác thực', 'fixed.category_code':'Nhóm hành động quản lý',
        'fixed.chanwidth':'Độ rộng kênh công bố', 'fixed.sequence':'Số thứ tự trường quản lý',
        'ds.current_channel':'Kênh trong tham số DS', 'tim.dtim_count':'Số beacon đến DTIM',
        'tim.dtim_period':'Chu kỳ DTIM theo beacon', 'tim.bmapctl.multicast':'Cờ lưu lượng nhóm chờ gửi',
        'tim.bmapctl.offset':'Độ lệch bản đồ TIM', 'country_info.environment':'Mã môi trường hoạt động',
        'rsn.version':'Phiên bản thông tin bảo mật RSN', 'rsn.gcs.type':'Loại mã hóa nhóm',
        'rsn.pcs.count':'Số bộ mã hóa cặp', 'rsn.akms.count':'Số bộ xác thực và quản lý khóa',
        'rsn.capabilities.preauth':'Hỗ trợ tiền xác thực', 'rsn.capabilities.no_pairwise':'Không dùng khóa cặp',
        'rsn.capabilities.ptksa_replay_counter':'Mã bộ đếm chống phát lại khóa cặp',
        'rsn.capabilities.gtksa_replay_counter':'Mã bộ đếm chống phát lại khóa nhóm',
        'rsn.capabilities.mfpr':'Bắt buộc bảo vệ khung quản lý (PMF)',
        'rsn.capabilities.mfpc':'Hỗ trợ bảo vệ khung quản lý (PMF)',
        'rsn.capabilities.peerkey':'Hỗ trợ khóa ngang hàng',
        'tcprep.trsmt_pow':'Công suất phát báo cáo (dBm)', 'tcprep.link_mrg':'Biên liên kết báo cáo (dB)'},
}.items():
    qualifier = 'Radiotap có trường ' if prefix.endswith('present.') else (
        'Khả năng công bố · ' if prefix.endswith('capabilities.') else '')
    GLOSSARY.update({prefix+k: qualifier+v for k, v in entries.items()})


def explain_row(booster, schema, classes, threads, vector, scores):
    values = np.frombuffer(vector, dtype='<f4')
    if len(values) != len(schema.names) or not np.isfinite(values).any() or np.isinf(values).any():
        raise PredictionError('Đầu vào giải thích không hợp lệ.')
    frame = pd.DataFrame([values], columns=schema.names)
    options = dict(num_threads=threads, validate_features=True)
    raw = np.asarray(booster.predict(frame, raw_score=True, **options))
    contributions = np.asarray(booster.predict(frame, pred_contrib=True, **options))
    width = len(values) + 1
    if raw.shape != (1, len(classes)) or contributions.shape != (1, width * len(classes)):
        raise PredictionError('Sai kích thước đầu ra đa lớp.')
    blocks = contributions.reshape(len(classes), width)
    actual = np.exp(raw[0] - raw.max())
    expected = [scores[ID_TO_LABEL[i]] for i in classes]
    if (not np.isfinite(blocks).all() or not np.isfinite(raw).all()
            or not np.allclose(blocks.sum(axis=1), raw[0], atol=1e-7, rtol=1e-8)
            or not np.allclose(actual / actual.sum(), expected, atol=1e-9, rtol=1e-8)):
        raise PredictionError('Điểm thô, tổng đóng góp hoặc điểm lưu không khớp.')
    features = [{'name': m['feature'], 'field': m['awid_field'], 'tshark': m['tshark_field'],
                 'meaning': GLOSSARY[m['awid_field']], 'value': None if np.isnan(v) else float(v)}
                for m, v in zip(feature_mapping(schema), values)]
    return {'features': features, 'classes': {
        ID_TO_LABEL[c]: {'base': float(blocks[i, -1]), 'raw': float(raw[0, i]),
                         'contributions': blocks[i, :-1].tolist()} for i, c in enumerate(classes)}}
