"""Reviewed, local defensive guidance; never commands or automatic response.

Mapping broad WLAN guidance to an AWID category is an application interpretation,
not a claim that the classifier determined an exploit, a sender or compromise.
"""

from copy import deepcopy

SOURCES = [
    {'title': 'NIST SP 800-153 - WLAN configuration and monitoring (2012)',
     'url': 'https://csrc.nist.gov/pubs/sp/800/153/final'},
    {'title': 'NSA - Securing Wireless Devices in Public Settings (2021)',
     'url': 'https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/2711968/nsa-issues-guidance-on-securing-wireless-devices-in-public-settings/'},
]
GUIDANCE = {
    1: ['Đối chiếu thời điểm với log AP/controller, tải mạng và gián đoạn dịch vụ; phân biệt nhiễu, lưu lượng hợp lệ và bất thường.',
        'Lưu bằng chứng cần thiết, kiểm tra cấu hình và cập nhật firmware theo nhà sản xuất; chỉ áp dụng giới hạn lưu lượng sau khi xác minh.'],
    2: ['Đối chiếu AP/BSSID với danh sách thiết bị được phép và log quản trị; một nhãn model chưa chứng minh AP giả.',
        'Xác nhận đúng mạng trước khi kết nối, tắt tự kết nối mạng không tin cậy; dùng kết nối mã hóa và VPN phù hợp khi cần.'],
    3: ['Kiểm tra capture và log AP để xác minh frame bất thường; không suy diễn nhãn Injection thành SQL injection hay khai thác cụ thể.',
        'Rà soát cấu hình xác thực/mã hóa và firmware; giữ bằng chứng, chuyển quản trị viên điều tra trước khi thay đổi mạng.'],
}


def recommendations(class_id):
    return {'actions': list(GUIDANCE.get(class_id, [])), 'sources': deepcopy(SOURCES),
            'reviewed_on': '2026-12-04',
            'scope': 'Ứng dụng liên hệ hướng dẫn WLAN chung với nhóm dự đoán. Cần xác minh bằng chứng AP/client; không tự động thay đổi mạng.'}
