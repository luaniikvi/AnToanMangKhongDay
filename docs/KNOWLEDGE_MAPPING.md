# Từ kiến thức Wi-Fi đến bằng chứng trong Sentinel

Mỗi mục nối khái niệm, rủi ro và thao tác kiểm tra. Số trang tính từ 1 trong PDF ở BaiHoc, không theo số slide in trên trang. Cột giới hạn cho biết điều chưa thể kết luận từ dữ liệu.

| Chủ đề và nguồn | Khái niệm và ý nghĩa an toàn | Đối chiếu trong công cụ | Giới hạn |
|---|---|---|---|
| Sóng vô tuyến · Ch.1 tr.13,17,27 | Tần số mô tả dao động. Suy hao và fading làm thay đổi công suất thu, có thể gây mất mẫu | Xem tần số MHz, RSSI dBm theo giây, feat_47 và feat_60 | Tín hiệu yếu không chứng minh gây nhiễu. Thiếu Radiotap có thể thiếu cả hai trường |
| IEEE 802.11 · Ch.2 tr.29–33 | Chuẩn MAC và PHY cho WLAN. Cấu trúc khung quyết định bằng chứng có thể thu | Kiểm tra liên kết và giải mã WLAN trước suy luận, độ dài feat_7 và feat_8 | Ethernet hoặc IP riêng lẻ không thay thế khung Wi-Fi |
| Management · Ch.2 tr.33–35 | Quản lý khám phá, xác thực và liên kết. Thông báo sai có thể đánh lừa trạm | Lọc Management, xem Beacon, Probe Response, feat_65, feat_66, feat_107 | Thông báo là thông tin bên phát công bố |
| Control · Ch.2 tr.31 | RTS, CTS và ACK điều phối môi trường truyền. Hữu ích khi xem tranh chấp | Lọc Control, xem RA, TA và loại con | ACK có thể thiếu SA, BSSID hoặc SSID |
| Data · Ch.2 tr.30,32 | Khung dữ liệu vận chuyển thông tin hoặc tín hiệu điều khiển QoS. Hướng truyền giúp hiểu vai trò địa chỉ | Lọc Data, đối chiếu DS và QoS feat_144, feat_145 | Không giải mã nội dung người dùng |
| Frame Control · Ch.2 tr.29–31, Ch.3 tr.36–37 | Loại, loại con, To DS, From DS, Retry và Protected mô tả cách xử lý khung | feat_63, 65, 66, 67, 69, 72 và chi tiết khung | Retry có thể do mất sóng. Protected không chứng minh mạng dùng WPA3 |
| AP và Station · Ch.2 tr.11,33–35 | AP cung cấp truy cập trong BSS hạ tầng. STA có thể được xác thực nhưng chưa liên kết | Xem khung công bố ESS và địa chỉ đơn hướng SA, DA, TA, RA | Số MAC không phải số thiết bị kết nối. Địa chỉ có thể ngẫu nhiên hóa |
| SSID và BSSID · Ch.2 tr.11,33, Ch.7 tr.23 | SSID đặt tên mạng. BSSID nhận diện BSS. Nhiều BSS có thể phục vụ cùng tên | Xem SSID và BSSID trong khung Beacon hoặc Probe Response khi có dữ liệu | Tên ẩn hoặc địa chỉ bị giả mạo cần bằng chứng bổ sung |
| Monitor Mode · Ch.6 tr.23–24 nói về thu khung | Chế độ giám sát chuyển khung vô tuyến cho phần mềm trên kênh quan sát | Xem chẩn đoán WlanHelper, Dumpcap, Npcap và kết quả giải mã TShark | Phần về driver là triển khai của dự án. Có driver chưa chứng minh thu được khung |
| WIDS và WIPS · Ch.4 tr.3, Ch.7 tr.11 | IDS phát hiện và báo cho người vận hành. IPS có thể can thiệp | Sentinel phân loại và tổng hợp bằng chứng, cho phép review | Không chặn, ngắt kết nối hoặc xác nhận sự cố tự động |
| DoS và Flooding · Ch.6 tr.38–42, Ch.8 tr.19 | DoS làm giảm khả dụng. Flooding có thể gây quá tải dịch vụ | So hàng Flooding trong ma trận với cột Normal. Đối chiếu tải AP và thời điểm | Nhãn từng khung không chứng minh gián đoạn. Cửa sổ CSV là số dòng |
| Impersonation · Ch.8 tr.9,19 | Mạo danh có thể lợi dụng sự tin cậy vào định danh mạng | Đối chiếu dự đoán với nhãn gốc, khung liên quan và nhật ký quản trị | Mô hình chỉ phân loại mẫu, không xác thực danh tính thiết bị |
| Injection · Ch.8 tr.19–20 liên quan tính toàn vẹn | Chèn khung trái phép có thể làm sai lệch trao đổi. Injection là nhãn AWID | Xem loại khung, cờ và đóng góp cục bộ, đối chiếu capture và log | Chưa xác minh bài giảng định nghĩa nhãn AWID. Không phải SQL injection |
| WPA2 và WPA3 · Ch.8 tr.41–42 về WPA2 | WPA2 dựa trên 802.11i. WPA3-Personal dùng SAE. Thông tin RSN hỗ trợ kiểm tra cấu hình | Xem phiên bản RSN, bộ mã và loại AKM công bố. feat_125–128 mô tả một phần | Không tìm được trang WPA3 trực tiếp. Không suy phiên bản từ một bit. AWID 2 thu trong môi trường WEP |
| PMF · Ch.7 tr.12 về bảo vệ khung quản lý | PMF bảo vệ một số khung quản lý quan trọng, giảm rủi ro giả mạo | feat_134 MFPR là yêu cầu, feat_135 MFPC là khả năng | Công bố khả năng khác với thương lượng và kiểm tra tính toàn vẹn thực tế |
| 802.1X và RADIUS · Ch.8 tr.35,38,45 | Kiểm soát truy cập dựa trên xác thực. AP có thể chuyển yêu cầu tới máy chủ RADIUS | Xem thông tin AKM khi có. Đối chiếu nhật ký xác thực nếu được cung cấp hợp lệ | Không có log RADIUS, chưa triển khai phát hiện riêng hoặc kết luận danh tính |
| Wireshark và TShark · Ch.4 tr.11, Ch.6 tr.23–24 về sniffer | Công cụ phân tích giao thức giúp kiểm tra trường quan sát và phân biệt lỗi thu | Dùng cùng số khung PCAP trong Wireshark và Sentinel, so tên trường tại tab 75 đầu vào | Quy trình TShark 5.0.x thuộc dự án. Cần cặp chuẩn PCAP và CSV để xác nhận tương đương AWID |

## Cách đọc một quyết định

Chọn dòng có nhãn thật và xem cả bốn điểm. Chọn lớp dự đoán, sau đó chọn lớp thật. Cùng một giá trị có thể làm tăng điểm thô của lớp này và giảm điểm lớp khác. Đóng góp giải thích cách mô hình tính điểm. Khi điều tra, cần thêm nguồn chứng cứ độc lập.

## Danh mục bài giảng

Ch.1 Introductions · Ch.2 802-11 Standard · Ch.3 WLAN · Ch.4 ModernNetworkThreats · Ch.6 Attacks · Ch.7 Components WS · Ch.8 WLAN Security. Tài liệu nhận xét Kien-thuc-va-phan-con-thieu-WiFi-AI.pdf tr.2–6 và So-tay-WiFi-Sentinel-AI.pdf là tài liệu tổng hợp.
