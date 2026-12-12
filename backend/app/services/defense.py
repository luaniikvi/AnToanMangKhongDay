"""Reviewed defensible guidance per classifier category, never commands.

Mapping an AWID label to an ATT&CK technique is an *application interpretation*
for operator context. It is not a claim that the classifier observed an exploit,
identified a sender, or proved a compromise. Sources are public and cited.
"""

from copy import deepcopy

VERSION = "playbook-v1"

SOURCES = [
    {"title": "NIST SP 800-153 - Guidelines for Securing Wireless LANs (2012)",
     "url": "https://csrc.nist.gov/pubs/sp/800/153/final"},
    {"title": "NIST SP 800-97 - Establishing Wireless Robust Security Networks (2007)",
     "url": "https://csrc.nist.gov/pubs/sp/800/97/final"},
    {"title": "NSA - Securing Wireless Devices in Public Settings (2021)",
     "url": "https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/2711968/nsa-issues-guidance-on-securing-wireless-devices-in-public-settings/"},
    {"title": "CISA - Wi-Fi security best practices",
     "url": "https://www.cisa.gov/news-events/news/securing-wireless-network"},
    {"title": "IEEE 802.11w - Protected Management Frames",
     "url": "https://standards.ieee.org/ieee/802.11w/3691/"},
]
GUIDANCE = {
    0: {
        "label": "Normal",
        "summary": "Không có dấu hiệu bất thường. Đây là trạng thái cần duy trì, không phải kết luận đã kiểm chứng an toàn.",
        "indicators": ["Phân bố khung và cờ điều khiển nằm trong dải quan sát bình thường",
                       "Độ phủ đặc trưng đủ cao, không có cụm score cao liên tiếp"],
        "actions": ["Tiếp tục giám sát thụ động, giữ baseline theo giờ và theo kênh",
                    "Cập nhật firmware AP/controller theo khuyến nghị nhà sản xuất",
                    "Duy trì WPA2-Enterprise hoặc WPA3 và bật Protected Management Frames"],
        "mitre": [],
        "false_positive": "Lưu lượng Normal bị bỏ sót không tạo cảnh báo; thiếu đặc trưng có thể che một bất thường thật.",
    },
    1: {
        "label": "Flooding",
        "summary": "Nhóm dự đoán tương ứng mẫu khung dày đặc bất thường. Cần đối chiếu tải thật và log hạ tầng trước khi kết luận.",
        "indicators": ["Mật độ khung tăng vọt trong cửa sổ ngắn",
                       "Khung quản lý/điều khiển chiếm tỉ lệ cao bất thường",
                       "Client mất kết nối hoặc độ trễ tăng cùng thời điểm"],
        "actions": ["Đối chiếu thời điểm với log AP/controller, số client và mức tải",
                    "Kiểm tra tính năng chống flood / rate-limit của AP trước khi bật",
                    "Tách VLAN quản trị, giới hạn số khung quản lý mỗi client nếu thiết bị hỗ trợ",
                    "Ghi nhận bằng chứng (timestamp, kênh, BSSID) trước khi thay đổi cấu hình"],
        "mitre": [{"id": "T1498", "name": "Network Denial of Service", "note": "Mẫu lưu lượng gây nghẽn"},
                  {"id": "T1499", "name": "Endpoint Denial of Service", "note": "Ảnh hưởng client/AP"}],
        "false_positive": "Tải cao hợp lệ (sự kiện, sao lưu, roaming hàng loạt) có thể giống flooding.",
    },
    2: {
        "label": "Impersonation",
        "summary": "Nhóm dự đoán tương ứng mẫu khung giống hành vi mạo danh BSSID/AP. Một nhãn model chưa chứng minh AP giả.",
        "indicators": ["Khung quản lý có cấu hình giống AP thật nhưng khác nguồn",
                       "Beacon/probe response trùng SSID với BSSID lạ",
                       "Client chuyển sang AP cùng tên nhưng tín hiệu khác thường"],
        "actions": ["Đối chiếu BSSID quan sát với danh sách AP được phép và log quản trị",
                    "Yêu cầu xác thực chứng chỉ/802.1X để client từ chối AP không có CA hợp lệ",
                    "Bật Protected Management Frames và tắt tự kết nối mạng không tin cậy",
                    "Dùng VPN cho lưu lượng nhạy cảm khi ở mạng công cộng"],
        "mitre": [{"id": "T1557", "name": "Adversary-in-the-Middle", "note": "AP giả / evil twin"},
                  {"id": "T1036", "name": "Masquerading", "note": "Mạo danh SSID/BSSID"}],
        "false_positive": "Roaming, mesh, hay AP có nhiều radio cùng SSID tạo mẫu giống mạo danh.",
    },
    3: {
        "label": "Injection",
        "summary": "Nhóm dự đoán tương ứng mẫu chèn khung bất thường. Không suy diễn thành SQL injection hay một khai thác cụ thể.",
        "indicators": ["Khung không khớp chuỗi bắt tay hoặc thứ tự sequence",
                       "Khung dữ liệu xuất hiện khi chưa hoàn tất xác thực",
                       "Cờ protected/retry/fragment bất thường so với baseline"],
        "actions": ["Kiểm tra capture và log AP để xác minh frame cụ thể trước khi kết luận",
                    "Rà soát cấu hình xác thực, mã hoá và firmware AP/controller",
                    "Bật PMF, ưu tiên WPA3 hoặc WPA2-Enterprise, loại bỏ TKIP/WEP",
                    "Giữ bằng chứng rồi chuyển quản trị viên điều tra trước khi thay đổi mạng"],
        "mitre": [{"id": "T1557", "name": "Adversary-in-the-Middle", "note": "Chèn/chiếm phiên"},
                  {"id": "T1190", "name": "Exploit Public-Facing Application", "note": "Khai thác dịch vụ lộ diện"}],
        "false_positive": "Retransmission, aggregation và roaming hợp lệ tạo mẫu khung dễ nhầm là chèn.",
    },
}

SCOPE = ("Ứng dụng liên hệ nhãn phân loại với hướng dẫn WLAN công khai. Cần xác minh bằng chứng "
         "AP/client và log hạ tầng; không tự động thay đổi cấu hình mạng.")


def playbook(class_id) -> dict:
    try:
        entry = GUIDANCE[int(class_id)]
    except (KeyError, TypeError, ValueError):
        return {"label": None, "summary": "Không có playbook cho nhóm này.", "indicators": [],
                "actions": [], "mitre": [], "false_positive": None,
                "sources": deepcopy(SOURCES), "scope": SCOPE, "version": VERSION}
    return {**deepcopy(entry), "sources": deepcopy(SOURCES), "scope": SCOPE, "version": VERSION}


def recommendations(class_id):
    """Backwards-compatible shape kept for existing alert/report callers."""
    return {"actions": list(GUIDANCE.get(class_id, {}).get("actions", [])),
            "sources": deepcopy(SOURCES), "reviewed_on": "2026-12-12", "scope": SCOPE}


def catalogue() -> list[dict]:
    return [playbook(key) for key in sorted(GUIDANCE)]
