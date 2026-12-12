"""Plain-language desktop views of existing results; never infer ground truth."""

from dataclasses import dataclass
import math


CLASSES = {'normal': 'Bình thường', 'flooding': 'Flooding',
           'impersonation': 'Giả mạo', 'injection': 'Chèn gói'}
CLASS_COMPACT = dict(CLASSES)
CLASS_FULL = {'normal': 'Bình thường', 'flooding': 'Dồn dập gói (Flooding)',
              'impersonation': 'Giả mạo danh tính (Impersonation)',
              'injection': 'Chèn gói tin (Packet Injection)'}
CLASS_DESCRIPTIONS = {
    'impersonation': 'Giả mạo định danh của trạm Wi-Fi (STA) hoặc điểm truy cập (AP), chẳng hạn địa chỉ MAC/BSSID, để đóng vai thực thể hợp lệ.',
    'injection': 'Chèn các frame IEEE 802.11 được chế tạo hoặc phát lại vào kênh truyền nhằm can thiệp quá trình trao đổi dữ liệu.',
}
STATUSES = {'queued': 'Đang chờ', 'running': 'Đang phân tích', 'complete': 'Hoàn tất',
            'failed': 'Không hoàn tất', 'cancelled': 'Đã hủy', 'ok': 'Đã phân loại',
            'predicted': 'Đã phân loại', 'low_confidence': 'Cần kiểm tra thêm',
            'insufficient_data': 'Chưa đủ thông tin',
            'open': 'Chưa xử lý', 'investigating': 'Đang xem xét', 'resolved': 'Đã xử lý',
            'valid': 'Hợp lệ', 'provisional': 'Tạm thời', 'invalidated': 'Đã mất hiệu lực',
            'idle': 'Chưa hoạt động', 'starting': 'Đang khởi động', 'stopping': 'Đang dừng', 'ready': 'Sẵn sàng'}
MODES = {'offline': 'File offline', 'replay': 'Phát lại file', 'live': 'Thu trực tiếp'}


def number(value):
    return '—' if value is None else f'{int(value):,}'.replace(',', '.')


def cell(column, value):
    if value is None:
        return '—'
    if column in ('predicted_label', 'category'):
        return CLASSES.get(value, value)
    if column == 'title':
        for key in ('flooding','impersonation','injection'):
            if value==key.title()+' prediction cluster':
                return CLASSES[key]
    if column in ('status', 'evidence_status'):
        return STATUSES.get(value, value)
    if column == 'mode':
        return MODES.get(value, value)
    if column in ('prediction_score', 'score') and isinstance(value, (float, int)):
        return f'{value:.3f}'
    if column == 'severity':
        return {'low': 'Thấp', 'medium': 'Trung bình', 'high': 'Cao'}.get(value, value)
    if column == 'scope':
        return {'retained_detections': 'Chi tiết dự đoán', 'threat_events': 'Sự kiện cần xem xét'}.get(value, value)
    if column in ('summary.samples', 'sample_count', 'source_row') and isinstance(value, int):
        return number(value)
    return str(value)


def friendly_error(code):
    return {
        'not_80211': 'Có frame không giải mã được thành Wi-Fi 802.11. Hãy thử một file capture 802.11 hợp lệ khác.',
        'wrong_link_type': 'File chứa gói Ethernet/IP hoặc loại gói không phù hợp. Model này cần capture Wi-Fi 802.11.',
        'malformed_frame': 'File có frame lỗi. Chưa thể xác nhận kết quả phân tích của toàn bộ file.',
        'truncated_frames': 'Một số frame bị cắt ngắn khi thu. Hãy dùng capture giữ đủ dữ liệu của frame.',
        'empty_capture': 'File không có gói tin để phân tích.',
        'empty_input': 'File đang trống. Hãy chọn file có dữ liệu.',
        'csv_width': 'Số cột CSV không đúng cấu trúc AWID. Hãy kiểm tra loại dữ liệu và lựa chọn cấu trúc CSV.',
        'incompatible_values': 'File chứa giá trị không đọc được. Hãy kiểm tra cấu trúc và nội dung file.',
        'tool_timeout': 'Đọc capture vượt thời gian cho phép. Hãy thử file nhỏ hơn hoặc kiểm tra TShark.',
        'missing_tshark': 'Chưa tìm thấy TShark để đọc file capture.',
        'cancelled': 'Bạn đã hủy phân tích. Kết quả tạm không được dùng làm kết luận.',
        'terminal_persistence_failed': 'Chưa lưu được kết quả hoàn tất. Không coi kết quả tạm là kết quả đã xác nhận.',
    }.get(code)


@dataclass(frozen=True)
class AnalysisPresentation:
    phase: str
    heading: str
    message: str
    guidance: str
    tone: str = 'accent'
    source: str = ''
    progress: float | None = None
    metrics: tuple = (None, None, None, None)
    notices: tuple = ()
    can_report: bool = False


def present_analysis(job):
    if not job:
        return AnalysisPresentation('Sẵn sàng', 'Bắt đầu với một file của bạn',
            'Chọn file CSV, PCAP hoặc PCAPNG, sau đó bấm Bắt đầu phân tích.',
            'Kết quả tóm tắt và hướng dẫn bước tiếp theo sẽ xuất hiện ở đây.')
    status = job.get('status', 'queued')
    summary = job.get('summary') or {}
    progress = job.get('progress') or {}
    samples = summary.get('samples', progress.get('processed_samples', 0))
    source = f"{MODES.get(job.get('mode'), job.get('mode', 'File offline'))}  ·  {job.get('filename', '')}"
    fraction = progress.get('fraction')
    fraction = min(100., max(0., fraction * 100)) if isinstance(fraction, (int, float)) and math.isfinite(fraction) else None
    durable = status == 'complete' and not job.get('results_provisional', False) and job.get('terminal_status_durable', True)
    if not durable:
        if status in ('failed', 'cancelled') or (status == 'complete' and not durable):
            code = (job.get('error') or {}).get('code', 'terminal_persistence_failed' if status == 'complete' else status)
            message = friendly_error(code) or 'Phân tích chưa hoàn tất. Mở Thông tin kỹ thuật để xem nguyên nhân chi tiết.'
            return AnalysisPresentation(STATUSES.get(status, status),
                'Đã hủy phân tích' if status == 'cancelled' else 'Chưa có kết quả hoàn tất', message,
                'Chọn file khác hoặc kiểm tra nguyên nhân rồi phân tích lại.',
                'warn' if status == 'cancelled' else 'bad', source, fraction,
                (samples, None, None, None), ('Các kết quả tạm không được dùng để kết luận về toàn bộ file.',))
        return AnalysisPresentation(STATUSES.get(status, 'Đang xử lý'),
            'Đang chờ đến lượt' if status == 'queued' else 'Đang phân tích file…',
            'Ứng dụng đang đọc dữ liệu và chạy model trên máy. Bạn có thể hủy tác vụ nếu cần.',
            'Kết quả đang xử lý là tạm thời. Hãy chờ thông báo Hoàn tất.',
            'accent', source, fraction, (progress.get('processed_samples', samples), None, None, None))
    counts = summary.get('class_counts') or {}
    normal = counts.get('normal', 0)
    suspicious = sum(counts.get(key, 0) for key in ('flooding', 'impersonation', 'injection'))
    predicted = summary.get('predicted_samples', normal + suspicious)
    insufficient = summary.get('insufficient_samples', 0)
    uncertain = summary.get('low_confidence_samples', 0)
    single_value = (summary.get('input_information') or {}).get('single_value_samples', 0)
    notices = ['Nhãn và điểm do model dự đoán; chưa phải xác nhận tấn công hay chứng nhận mạng an toàn.']
    if single_value:
        unit = 'dòng dữ liệu' if summary.get('input_kind') == 'csv' else 'gói tin'
        notices.append(f'Có {number(single_value)} {unit} chỉ đọc được một thông tin. '
                       'Hãy kiểm tra file đầu vào và đối chiếu kết quả trước khi sử dụng.')
    if uncertain:
        notices.append(f'{number(uncertain)} mẫu có điểm thấp, cần kiểm tra thêm trước khi sử dụng kết quả.')
    if insufficient:
        notices.append(f'{number(insufficient)} mẫu thiếu dữ liệu và không có nhãn dự đoán.')
    retention = job.get('retention') or {}
    omitted = retention.get('omitted_rows', max(0, samples - summary.get('retained_detections', samples)))
    if omitted:
        notices.append(f'Tóm tắt bao gồm toàn bộ file; {number(omitted)} chi tiết không được giữ do giới hạn lưu trữ.')
    capture = (summary.get('compatibility') or {}).get('capture') or {}
    if 105 in capture.get('link_types', []):
        notices.append('Bản ghi không kèm thông tin đo sóng Wi-Fi; kết quả phân tích có giới hạn.')
    if not predicted:
        heading, tone = 'Chưa đủ dữ liệu để nhận định', 'warn'
        message = f'Đã đọc {number(samples)} mẫu, nhưng chưa có mẫu đủ dữ liệu để phân loại.'
        guidance = 'Kiểm tra cấu trúc CSV hoặc chọn capture 802.11 có đủ dữ liệu hơn.'
    elif suspicious:
        heading, tone = f'{number(suspicious)} mẫu cần xem xét', 'warn'
        categories = ', '.join(f'{CLASSES[key]}: {number(counts.get(key))}' for key in ('flooding', 'impersonation', 'injection') if counts.get(key))
        message = f'Phân tích xong {number(samples)} mẫu. Model đưa ra dự đoán bất thường: {categories}.'
        guidance = 'Xem bảng Chi tiết kết quả, đối chiếu nguồn dữ liệu và tạo báo cáo nếu cần.'
    elif single_value:
        heading, tone = 'Thông tin đầu vào còn hạn chế', 'warn'
        message = 'Model chưa đưa ra dự đoán bất thường, nhưng một phần dữ liệu cung cấp rất ít thông tin.'
        guidance = 'Kiểm tra file nguồn và đọc lưu ý bên dưới trước khi sử dụng kết quả.'
    elif uncertain or insufficient:
        heading, tone = 'Hoàn tất · Cần kiểm tra chất lượng dữ liệu', 'warn'
        message = f'Model chưa đưa ra dự đoán bất thường trên {number(predicted)} mẫu đã phân loại, nhưng có kết quả thiếu dữ liệu hoặc điểm thấp.'
        guidance = 'Đọc các lưu ý bên dưới và kiểm tra những dòng có điểm thấp hoặc thiếu dữ liệu.'
    else:
        heading, tone = 'Chưa ghi nhận dự đoán bất thường', 'good'
        message = f'Phân tích hoàn tất: {number(normal)} mẫu được model xếp vào nhóm Bình thường.'
        guidance = 'Bạn có thể xem chi tiết, tạo báo cáo hoặc chọn file tiếp theo.'
    return AnalysisPresentation('Hoàn tất', heading, message, guidance, tone, source, 100.,
                                (samples, normal, suspicious, insufficient), tuple(notices), True)
