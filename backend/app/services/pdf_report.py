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
    bundled = Path(__file__).resolve().parents[1] / "static" / "vendor" / "fonts"
    for regular, bold in (
        ('C:/Windows/Fonts/arial.ttf', 'C:/Windows/Fonts/arialbd.ttf'),
        ('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'),
        (str(bundled / "NotoSerif-400.ttf"), str(bundled / "NotoSerif-700.ttf")),
    ):
        if Path(regular).is_file() and Path(bold).is_file():
            return regular, bold
    return None


def capabilities():
    library = importlib.util.find_spec('reportlab') is not None
    fonts = font_files() is not None
    return {'csv': True, 'xlsx': importlib.util.find_spec('xlsxwriter') is not None, 'pdf': library and fonts, 'pdf_scope': 'threat_events',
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


def render(output, job, metadata, analysis, alerts):
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.colors import HexColor
    from reportlab.lib.utils import simpleSplit
    from reportlab.pdfbase.pdfmetrics import stringWidth
    from .report_summary import AUTO_NOTE, COLORS, LABELS, PRIORITY, STATES, date_text, percent

    regular, bold = register_fonts()
    width, height = A4
    left, right = 40, width - 40
    span = right - left
    ink, muted, accent, line = "#112F40", "#496273", "#007B73", "#DAE5EB"
    canvas = Canvas(output, pagesize=A4, pageCompression=1)
    network = analysis.get("network")
    title = "Báo cáo phân tích an toàn mạng" if network else "Báo cáo phân tích an toàn Wi-Fi"
    title = analysis.get("title", title)
    canvas.setTitle("WiFi Sentinel • " + title)
    canvas.setAuthor("WiFi Sentinel AI")
    page = y = 0

    def label(x, pos, value, size=9, color=ink, strong=False, align_right=False):
        canvas.setFont(bold if strong else regular, size)
        canvas.setFillColor(HexColor(color))
        draw = canvas.drawRightString if align_right else canvas.drawString
        draw(x, pos, str(value))

    def box(x, top, w, h, color, radius=0):
        canvas.setFillColor(HexColor(color))
        canvas.roundRect(x, top-h, w, h, radius, stroke=0, fill=1)

    def lines(value, available, size):
        # Wrap long SSIDs, file names and unbroken review notes as plain text.
        clean = " ".join("".join(c if c.isprintable() else " " for c in str(value)).split())
        for row in simpleSplit(clean, regular, size, available):
            while stringWidth(row, regular, size) > available:
                n = max(1, int(len(row) * available / stringWidth(row, regular, size)))
                while n > 1 and stringWidth(row[:n], regular, size) > available:
                    n -= 1
                yield row[:n]
                row = row[n:]
            yield row

    def new_page():
        nonlocal page, y
        if page:
            canvas.showPage()
        page += 1
        if page > PDF_PAGE_LIMIT:
            raise ServiceError("pdf_page_limit", "Báo cáo vượt giới hạn trang PDF.", 413)
        box(0, height, width, 62, ink)
        canvas.setStrokeColor(HexColor("#54DFCA"))
        canvas.setLineWidth(1.7)
        p = canvas.beginPath()
        p.moveTo(51, height-18)
        for x, dy in [(62, 23), (62, 32), (59, 38), (51, 44), (43, 38), (40, 32), (40, 23)]:
            p.lineTo(x, height-dy)
        p.close()
        p.moveTo(46, height-30)
        p.lineTo(50, height-34)
        p.lineTo(57, height-26)
        canvas.drawPath(p)
        label(72, height-36, "WiFi Sentinel AI", 15, "#FFFFFF", True)
        label(right, height-34, ("AN TOÀN MẠNG    /    " if network else "AN TOÀN MẠNG WI-FI    /    ") + job["mode"].upper(), 9, "#BCECE7", True, True)
        box(left, 46, span, 1, line)
        label(left, 28, "WiFi Sentinel AI   /   Xuất ngày " + date_text(metadata["export_started_at"]), 8, muted)
        label(right, 28, f"Trang {page:02}", 8, accent, True, True)
        y = height - 94

    def reserve(points):
        if y - points < 52:
            new_page()

    def section(index, title, minimum=66):
        nonlocal y
        reserve(minimum)
        label(left, y, index, 10, accent, True)
        label(left+26, y, title, 13, ink, True)
        y -= 10
        box(left, y, span, 1, line)
        y -= 17

    def paragraph(value, color=ink, size=9.4, gap=7, indent=0):
        nonlocal y
        body = list(lines(value, span-indent, size))
        step = size + 4.2
        reserve(len(body)*step + gap)
        for row in body:
            reserve(step)
            label(left+indent, y, row, size, color)
            y -= step
        y -= gap

    new_page()
    label(left, y, title, 21, ink, True)
    y -= 34
    section("01", "Thông tin phiên")
    for name, value in analysis["facts"]:
        value = str(value)
        if len(value) > 260:
            value = value[:260] + " … (rút gọn)"
        body = list(lines(value, span-145, 9)) or ["—"]
        reserve(14*len(body)+5)
        label(left, y, name, 8.7, muted, True)
        for row in body:
            label(left+145, y, row)
            y -= 14
        y -= 5
    y -= 9
    if network:
        section("02", "Tổng quan lưu lượng", 280)
        metrics = analysis["metrics"]
        for i, (name, value) in enumerate(metrics):
            if i % 2 == 0:
                box(left, y+11, span, 19, "#F0F6F7" if i % 4 == 0 else "#FFFFFF")
            x = left + i % 2 * (span / 2)
            label(x+6, y-2, name, 8.6, muted)
            text = "—" if value is None else f"{value:.6g}" if isinstance(value, float) else str(value)
            label(x+span/2-8, y-2, text, 9.2, ink, True, True)
            if i % 2:
                y -= 19
        y -= 14
        paragraph(analysis["note"], muted, 8.6)
        ranked = sorted(network.get("protocols", {}).items(), key=lambda pair: -pair[1])[:6]
        if ranked:
            reserve(35 + 18 * len(ranked))
            label(left, y, "Giao thức chính theo số gói", 10, ink, True)
            label(right, y, "Tỷ lệ toàn phiên", 8.5, muted, align_right=True)
            y -= 19
            for name, count in ranked:
                share = count / network["packets"] if network["packets"] else 0
                label(left, y, next(lines(name, 136, 8.8), "—"), 8.8)
                box(left+142, y+7, 234, 7, "#E3ECEF")
                if share:
                    box(left+142, y+7, 234*share, 7, accent)
                label(right-75, y, count, 8.8, ink, align_right=True)
                label(right, y, percent(share), 8.8, ink, True, True)
                y -= 18
        if analysis["distribution"]:
            reserve(100)
            y -= 8
            label(left, y, "Wi-Fi · Dự đoán AWID 2", 10, ink, True)
            label(right, y, "Mẫu   /   Tỷ lệ   /   Điểm trung bình", 8.5, muted, align_right=True)
            y -= 18
            for key, count, share, score, n in analysis["distribution"]:
                box(left, y+7, 4, 10, COLORS[key], 1)
                label(left+10, y, LABELS[key], 9)
                label(right, y, f"{count if count is not None else '—'}   /   {percent(share)}   /   {percent(score)}",
                      9, ink, align_right=True)
                y -= 16
    else:
        section("02", "Tổng quan kết quả", 330)
        metrics = analysis["metrics"]
        card_width = (span-16)/3
        for i, index in enumerate((0, 1, 5)):
            x = left + i*(card_width+8)
            name, value = metrics[index]
            box(x, y+6, card_width, 53, "#ECF5F5", 5)
            label(x+10, y-10, name, 8, muted, True)
            label(x+10, y-36, "—" if value is None else value, 17, accent, True)
        y -= 69
        headers = [("Phân loại AI", left), ("Số mẫu", left+254), ("Tỷ lệ", left+330),
                   ("Điểm TB", left+422), ("Có điểm", right)]
        for i, (name, x) in enumerate(headers):
            label(x, y, name, 8.5, muted, True, i > 0)
        y -= 18
        for key, count, share, score, n in analysis["distribution"]:
            box(left, y+8, 4, 11, COLORS[key], 1)
            label(left+10, y, LABELS[key], 9, ink, True)
            box(left+101, y+6, 102, 6, "#E8EEF2", 2)
            if share:
                box(left+101, y+6, 102*share, 6, COLORS[key])
            for (_, x), value in zip(headers[1:], (count, percent(share), percent(score), n)):
                label(x, y, "—" if value is None else value, 9, ink, False, True)
            y -= 23
        for i, index in enumerate((2, 3, 4, 6, 7)):
            name, value = metrics[index]
            x = left + (i % 2) * 268
            label(x, y - (i//2)*17, name, 8.8, muted)
            label(x+226, y - (i//2)*17, "—" if value is None else value, 9, ink, True, True)
        y -= 57
        paragraph(analysis["note"], muted, 8.6)
        paragraph("Điểm TB là trung bình trên các mẫu còn điểm của từng lớp. Cảnh báo là sự kiện cần rà soát, không phải số cuộc tấn công đã xác minh.", muted, 8.6)
        if analysis["timeline"] and y >= 166:
            step, bins = analysis["timeline"]
            keys = ("flooding", "impersonation", "injection")
            maximum = max(sum(row[k] for k in keys) for row in bins)
            label(left, y-4, f"Dự đoán bất thường theo thời gian nguồn  ·  {step} giây/cột", 9, ink, True)
            label(right, y-4, f"Đỉnh {maximum} mẫu/cột", 8, muted, align_right=True)
            stride = span / len(bins)
            baseline = y-73
            for i, row in enumerate(bins):
                x = left + i*stride
                bottom = baseline
                box(x, y-16, stride*.83, 57, "#EFF4F6" if row["observed"] else "#FFFFFF")
                for key in keys:
                    if row[key]:
                        bar = 57 * row[key] / maximum
                        box(x, bottom+bar, stride*.83, bar, COLORS[key])
                        bottom += bar
            label(left, baseline-14, "Đầu khoảng lưu", 8, muted)
            label(left+119, baseline-14, "Cột trắng biểu thị khoảng không có mẫu lưu.", 8, muted)
            label(right, baseline-14, "Cuối khoảng lưu", 8, muted, align_right=True)
    if not (network and metadata.get("layout") == "ai_summary"):
        new_page()
    else:
        y -= 12
    for i, (title, observations) in enumerate(analysis["sections"], 3):
        section(f"{i:02}", title, 40 + len(list(lines(observations[0], span-14, 9.4)))*14)
        for value in observations:
            paragraph(value, indent=0)
        y -= 10

    if metadata["included_alerts"]:
        if metadata["included_alerts"] > 1 or y < 310:
            new_page()
        section("A", "Phụ lục · Cảnh báo Wi-Fi và bằng chứng")
        paragraph(f'{metadata["included_alerts"]}/{metadata["total_alerts"]} cảnh báo hợp lệ, theo thứ tự tạo. '
                  'Trạng thái phản ánh thời điểm đọc dữ liệu. Các sự kiện chưa được xác minh độc lập.', muted)
    for i, event in enumerate(alerts, 1):
        key = event["predicted_label"]
        evidence = event["evidence"]
        body = [
            f'{date_text(event["detected_at"])}  –  {date_text(event["last_observed_at"])}',
            f'{event["sample_count"]} mẫu · Dòng/khung {event["first_source_row"]} – {event["last_source_row"]} · '
            f'Điểm trung bình {percent(event["prediction_score"])} · {STATES[event["status"]]}',
            f'{event.get("ssid") or "SSID không xác định"}  /  {event.get("bssid") or "BSSID không xác định"}',
        ]
        samples = evidence.get("samples", [])[:3]
        if samples:
            body.append("Mẫu đối chiếu (dòng/khung · điểm AI): " + "   /   ".join(
                f'{sample.get("source_row", "—")} · {percent(sample.get("prediction_score"))}' for sample in samples))
        if evidence.get("peak_window_count") is not None:
            body.append(f'Đỉnh số mẫu trong cửa sổ chính sách: {evidence["peak_window_count"]}')
        if event["new_activity_after_review"]:
            body.append("Có hoạt động mới sau lần rà soát.")
        if event.get("note") and event["note"] != AUTO_NOTE:
            note = event["note"]
            body.append("Ghi chú: " + note[:240] + ("…" if len(note) > 240 else ""))
        reserve(40 + sum(13*len(list(lines(v, span, 8.6)))+3 for v in body))
        box(left, y+10, 4, 12, COLORS[key])
        label(left+10, y, f'{i:02}   {LABELS[key]}', 10, ink, True)
        label(right, y, "Ưu tiên: " + PRIORITY[event["severity"]], 9, muted, True, True)
        y -= 17
        for value in body:
            paragraph(value, size=8.6, gap=2)
        box(left, y+4, span, 1, line)
        y -= 15
    canvas.save()
    return page
