"""LightGBM local contributions. Vietnamese glossary keyed by verified AWID fields."""
import numpy as np
import pandas as pd

from file_manager import ID_TO_LABEL
from .awid_mapping import feature_mapping
from .errors import PredictionError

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
