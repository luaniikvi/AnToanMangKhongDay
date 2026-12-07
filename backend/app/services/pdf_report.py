"""Lazy, bounded Unicode PDF summaries; no browser/cloud/document subprocess."""

import importlib.util
from pathlib import Path
import threading

from .errors import ServiceError

PDF_EVENT_LIMIT = 30
PDF_PAGE_LIMIT = 40
_fonts_lock = threading.Lock()
_fonts = None


def font_files():
    for regular, bold in (
        ('C:/Windows/Fonts/arial.ttf', 'C:/Windows/Fonts/arialbd.ttf'),
        ('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'),
    ):
        if Path(regular).is_file() and Path(bold).is_file():
            return regular, bold
    return None


def capabilities():
    library = importlib.util.find_spec('reportlab') is not None
    fonts = font_files() is not None
    return {'csv': True, 'pdf': library and fonts, 'pdf_scope': 'threat_events',
            'pdf_event_limit': PDF_EVENT_LIMIT, 'pdf_page_limit': PDF_PAGE_LIMIT,
            'pdf_unavailable_reason': None if library and fonts else 'missing_reportlab' if not library else 'missing_unicode_font'}


def register_fonts():
    global _fonts
    with _fonts_lock:
        if _fonts is not None: return _fonts
        if not capabilities()['pdf']:
            raise ServiceError('pdf_unavailable', 'PDF requires ReportLab and a supported local Unicode font; CSV remains available', 503)
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        regular, bold = font_files()
        pdfmetrics.registerFont(TTFont('Sentinel', regular))
        pdfmetrics.registerFont(TTFont('SentinelBold', bold))
        _fonts = ('Sentinel', 'SentinelBold')
        return _fonts


def render(output, job, metadata, alerts):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.colors import HexColor
    from reportlab.pdfbase.pdfmetrics import stringWidth

    regular, bold = register_fonts()
    width, height = A4
    canvas = Canvas(output, pagesize=A4, pageCompression=1)
    canvas.setTitle('WiFi Sentinel AI - Threat review summary')
    canvas.setAuthor('WiFi Sentinel AI - local report')
    page = 0
    y = 0

    def new_page():
        nonlocal page, y
        if page: canvas.showPage()
        page += 1
        if page > PDF_PAGE_LIMIT:
            raise ServiceError('pdf_page_limit', 'PDF summary exceeded the page budget; use CSV for full evidence', 413)
        canvas.setFillColor(HexColor('#101e31')); canvas.rect(0, height-79, width, 79, stroke=0, fill=1)
        canvas.setFillColor(HexColor('#54d7e5')); canvas.setFont(bold, 17)
        canvas.drawString(42, height-36, 'WiFi Sentinel AI')
        canvas.setFont(regular, 9); canvas.setFillColor(HexColor('#ffffff'))
        canvas.drawString(42, height-57, 'THREAT REVIEW SUMMARY  |  '+job['mode'].upper())
        canvas.setFillColor(HexColor('#506078')); canvas.setFont(regular, 8)
        canvas.drawString(42, 29, 'Trang '+str(page)+' | '+metadata['export_started_at']+' | Local report')
        canvas.setFillColor(HexColor('#17283c')); y = height-104

    def text(value, size=9, strong=False, gap=5):
        nonlocal y
        face = bold if strong else regular
        # Raw text, never HTML/URLs evaluated by a document renderer.
        value = ''.join(char if ord(char) >= 32 else ' ' for char in str(value))
        words = value.split()
        lines = []
        line = ''
        for word in words:
            # Long hashes/IDs/notes wrap rather than overflow the content box.
            pieces = []
            while stringWidth(word, face, size) > width-84:
                cut = max(1, len(word)//2)
                while stringWidth(word[:cut], face, size) > width-84: cut -= 1
                pieces.append(word[:cut]); word = word[cut:]
            pieces.append(word)
            for piece in pieces:
                candidate = (line+' '+piece).strip()
                if line and stringWidth(candidate, face, size) > width-84:
                    lines.append(line); line = piece
                else: line = candidate
        lines.append(line)
        for line in lines:
            if y < 58: new_page()
            canvas.setFont(face, size); canvas.drawString(42, y, line)
            y -= size+4
        y -= gap

    new_page()
    text('BÁO CÁO TỔNG HỢP CẢNH BÁO', 15, True, 12)
    text('Mức ưu tiên hỗ trợ xem xét, không xác nhận tấn công hoặc thiệt hại. Score classifier chưa hiệu chỉnh.', 10)
    text('Phiên: '+job['id'])
    text('Nguồn: '+job['filename'])
    text('Mode / provenance: '+job['mode'].upper()+' / '+metadata['input_provenance'])
    text('SHA-256 nguồn: '+str(metadata['source_sha256']))
    text('Model SHA-256: '+str(job['summary'].get('model_checksum', metadata.get('model_checksum'))))
    text('Feature schema SHA-256: '+str(job['summary'].get('feature_schema_checksum', metadata.get('feature_schema_checksum'))))
    text('Mẫu đầu vào / chi tiết còn lưu: '+str(metadata['input_samples'])+' / '+str(metadata['retained_rows']))
    text('Sự kiện trong PDF / tổng sự kiện: '+str(metadata['included_alerts'])+' / '+str(metadata['total_alerts']))
    text('PDF là bản tóm tắt tối đa '+str(PDF_EVENT_LIMIT)+' sự kiện; CSV xuất toàn bộ sự kiện trong phạm vi đã chọn. Không bao gồm toàn bộ packet payload.')
    text('Nhãn Offline/Replay không chứng minh đang thu mạng trực tiếp. CSV thiếu timestamp được tổng hợp theo dòng, không suy ra packet rate. Kiểm chứng hiệu quả độc lập vẫn chờ dữ liệu.')
    text('Trạng thái review được đọc theo từng trang dữ liệu trong lúc xuất, không phải snapshot giao dịch đồng thời. Chỉ sự kiện đã tồn tại tại mốc xuất được bao gồm.')
    for event in alerts:
        # A separate event page makes evidence and advice easy to review and
        # bounds layout independently of long user-supplied review notes.
        new_page()
        text(event['predicted_label'].title()+' - '+event['mode'].upper(), 14, True)
        text('Alert ID: '+event['id'])
        text('Trạng thái / bằng chứng: '+event['status']+' / '+event['evidence_status'])
        text('Ưu tiên / policy: '+event['severity']+' / '+event['policy_severity']+(' (đã chỉnh thủ công)' if event['severity_overridden'] else ''))
        text('Số mẫu đủ điều kiện: '+str(event['sample_count'])+' | Dòng/frame: '+str(event['first_source_row'])+' - '+str(event['last_source_row']))
        text('Cơ sở cửa sổ: '+event['basis']+' | Score trung bình: '+str(round(event['prediction_score'] or 0, 4)))
        evidence = event['evidence']
        text('Peak window count: '+str(evidence.get('peak_window_count', 'không áp dụng'))+' | Policy: '+str(event['policy_version']))
        text('Quan sát cuối: '+event['last_observed_at'])
        text('Ghi chú review'+(' (rút gọn)' if len(event['note']) > 240 else '')+': '+event['note'][:240])
        if event['new_activity_after_review']:
            text('Có hoạt động đủ điều kiện mới sau lần review; cần xem xét lại.', 10, True)
        text('Bằng chứng mẫu (tối đa 3 mục trong PDF)', 10, True)
        for sample in evidence.get('samples', [])[:3]:
            text('Frame/dòng '+str(sample['source_row'])+' | score '+str(sample.get('prediction_score'))+' | coverage '+str(sample.get('feature_coverage'))+' | source time '+str(sample.get('source_timestamp')), 8)
        text('Khuyến nghị kiểm tra và phòng thủ', 11, True)
        for action in event['recommendations']['actions']: text(action)
        text('Ánh xạ hướng dẫn WLAN chung theo nhãn model là diễn giải của ứng dụng; chỉ thay đổi mạng sau khi xác minh và được phép.', 8)
        for source in event['recommendations']['sources']: text(source['title']+' - '+source['url'], 7)
    canvas.save()
    return page
