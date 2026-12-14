"""Readable presentation of persisted job facts; no inference or guessed values."""
from datetime import datetime

def summary_rows(job,metadata):
    summary=job.get('summary') or {};counts=summary.get('class_counts') or {}
    predicted=summary.get('predicted_samples');total=summary.get('samples')
    attacks=[counts.get(key) for key in ('flooding','impersonation','injection')]
    suspicious=sum(attacks) if all(type(value) is int for value in attacks) else None
    insufficient=summary.get('insufficient_samples');low=summary.get('low_confidence_samples')
    sparse=(summary.get('input_information') or {}).get('single_value_samples')
    if predicted==0:verdict='Chưa đủ dữ liệu để nhận định'
    elif suspicious:verdict=f'{suspicious:,} mẫu cần xem xét'.replace(',','.')
    elif suspicious is None or predicted is None:verdict='Chưa có đủ thông tin tổng hợp'
    elif insufficient or low or sparse:verdict='Cần kiểm tra chất lượng dữ liệu'
    else:verdict='Chưa ghi nhận dự đoán bất thường'
    def known(value):return 'Chưa có thông tin' if value is None else value
    def date(value):
        if not value:return 'Chưa có thông tin'
        try:return datetime.fromisoformat(value).astimezone().strftime('%d/%m/%Y %H:%M:%S %z')
        except (ValueError,TypeError):return str(value)
    mode=job.get('mode');modes={'offline':'Phân tích tệp (Offline)','replay':'Phát lại (Replay)','live':'Thu trực tiếp (Live)'}
    rows=[
        ('Báo cáo','Kết quả phát hiện tấn công mạng Wi-Fi bằng AI'),
        ('Tệp phân tích',job.get('filename') or 'Chưa có thông tin'),
        ('Chế độ',modes.get(mode,mode or 'Chưa có thông tin')),
        ('Bắt đầu phiên',date(job.get('created_at'))),('Thời điểm xuất',date(metadata.get('export_started_at'))),
        ('Kết quả tổng quát',verdict),
        ('Đơn vị đếm','Dòng dữ liệu CSV' if job.get('kind')=='csv' else 'Khung tin Wi-Fi (frame)'),
        ('Tổng số mẫu',known(total)),('Đã phân loại',known(predicted)),
        ('Bình thường',known(counts.get('normal'))),('Flooding',known(counts.get('flooding'))),
        ('Giả mạo',known(counts.get('impersonation'))),('Chèn gói',known(counts.get('injection'))),
        ('Dự đoán cần xem xét',known(suspicious)),('Chưa thể phân loại',known(insufficient)),
        ('Mẫu có điểm thấp',known(low)),('Mẫu chỉ có một thông tin quan sát',known(sparse)),
        ('Cảnh báo đã tổng hợp',known(metadata.get('total_alerts'))),
        ('Dòng chi tiết còn lưu',known(metadata.get('retained_rows'))),
        ('Phạm vi','Tóm tắt toàn bộ phiên; không xuất từng dòng dữ liệu kỹ thuật'),
        ('Cách đọc','Số mẫu là số dòng/gói được phân loại; không phải số cuộc tấn công'),
        ('Điểm AI','Điểm phân loại chưa hiệu chỉnh; không phải xác suất bị xâm nhập'),
        ('Lưu ý','Kết quả AI cần được đối chiếu; chưa xác nhận tấn công hoặc chứng nhận mạng an toàn'),
    ]
    if mode in ('offline','replay'):rows.append(('Nguồn dữ liệu','Phân tích dữ liệu có sẵn; không phải bằng chứng đang thu Wi-Fi trực tiếp'))
    return rows
