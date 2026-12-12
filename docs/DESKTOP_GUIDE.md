# Dùng WiFi Sentinel AI desktop SOC

Mở `start.bat` tại root dự án trên D:. Khi thanh trên cùng hiện **Hệ thống ổn định · AI sẵn sàng**, có thể bắt đầu. Launcher mở desktop PySide6, giữ các dịch vụ xử lý trên máy và không tự bật thu gói.

## Điều hướng và hiển thị

- Sidebar có tám trang và trạng thái đang chọn. **Thu gọn** giữ lại icon; rê chuột để xem tên.
- **Ctrl+K** tìm trang; **Ctrl+R** hoặc nút làm mới đọc lại trang hiện tại. Nút mặt trời đổi sáng/tối.
- **Cài đặt → Giao diện** chỉnh cỡ chữ12–16px; Ctrl+= / Ctrl+− điều chỉnh nhanh. Dark Mode là mặc định của runtime mới. Lựa chọn giao diện được lưu trong `runtime/desktop-appearance.json` trên D:.
- Bố cục chuyển các khối sang một cột khi hẹp, KPI sang hai cột. Kéo rộng cửa sổ hoặc cuộn dọc để đọc thêm. Kích thước tối thiểu1000×680; có tính Windows DPI.
- Nền/chữ/vùng chọn/hộp thoại chọn và lưu file đồng bộ theo theme. Thư mục mặc định của hộp mở file là `work/`, thư mục xuất là `work/exports/` trên D:.
- Dữ liệu được làm mới nền mà giữ vị trí đang đọc, dòng đã chọn và vị trí cuộn bảng. Thanh chờ chỉ xuất hiện khi yêu cầu lâu hơn150ms và có vùng cố định, tránh đẩy nội dung lên xuống. Không cần tắt tự làm mới để đọc kết quả.

## Phân tích một file

1. Chọn **Phân tích file → Chọn file từ máy**, hoặc kéo thả một file CSV/PCAP/PCAPNG vào vùng tải. Kéo thả chỉ chọn file, chưa tự phân tích.
2. PCAP/PCAPNG phải chứa Wi-Fi802.11/Radiotap tương thích. CSV chọn **AWID2 ·154/155 cột** hoặc **75 cột theo model** đúng dữ liệu nguồn. Không đổi đuôi file để ép tương thích.
3. Bấm **Bắt đầu phân tích**. Thanh chờ không có phần trăm khi chưa biết tổng; nút **Hủy tác vụ** chỉ bật khi có tác vụ chờ/chạy.
4. Đọc thẻ **Kết quả phân tích**, các KPI và **Bước tiếp theo**. Xem bảng ở **Chi tiết kết quả**; **Các lần phân tích** mở lại/xóa phiên qua xác nhận. JSON và mã lỗi ở **Thông tin kỹ thuật**.

| Hiển thị | Cách hiểu |
|---|---|
| Chưa ghi nhận dự đoán bất thường | Model xếp các mẫu đủ dữ liệu vào nhóm bình thường; chưa chứng nhận mạng an toàn |
| Có mẫu cần xem xét | Có dự đoán Flooding/Giả mạo danh tính/Chèn gói tin; cần đối chiếu nguồn |
| Thông tin đầu vào còn hạn chế | Có dòng/gói chỉ đọc được một thông tin; score cao vẫn cần kiểm tra dữ liệu |
| Cần kiểm tra chất lượng dữ liệu | Có điểm thấp hoặc mẫu thiếu thông tin; đọc các lưu ý |
| Chưa đủ dữ liệu để nhận định | Không có mẫu đủ dữ liệu để phân loại; không được hiểu là bình thường |
| Đang xử lý / Đã hủy / Không hoàn tất | Kết quả tạm chưa đại diện cho toàn bộ file |

**Chưa thể phân loại** đếm mẫu không có nhãn dự đoán. Mẫu vẫn có thể được phân loại nhưng kèm lưu ý hạn chế thông tin. Từng dòng hiển thị **Đã phân loại / Cần kiểm tra thêm / Chưa đủ thông tin**. Thiếu các trường chỉ tồn tại ở một số loại gói không đồng nghĩa mọi gói đều lỗi. Score chưa hiệu chỉnh, không phải xác suất bị xâm nhập.

Giao diện dùng tên gọn **Giả mạo / Chèn gói**, bỏ tiền tố “Cụm dự đoán…” ở cảnh báo tự động. Rê chuột để xem tên chuyên môn **Giả mạo danh tính (Impersonation)** / **Chèn gói tin (Packet Injection)** và định nghĩa đầy đủ. Trang **Mô hình AI** liệt kê bốn nhóm trên một dòng. Mã dữ liệu nội bộ/CSV vẫn là `impersonation` và `injection`, class ID2/3 không đổi.

File mẫu đã có trên D:, không cần tải thêm:

- `work/awid-test-search/files/AWID-CLS-R-Tst-demo-1000.csv`:1.000 dòng từ bản AWID Test mirror,250 dòng nhãn gốc mỗi nhóm; dành cho demo, không phải lưu lượng mạng độc lập. Bản đầy đủ vượt giới hạn upload32MiB, dùng CLI chunked.
- `work/offline-samples/wpa2linkuppassphraseiswireshark.pcap`:16 frame; `Network_Join_Nokia_Mobile.pcap`:1.180 frame. Không có nhãn đối chứng để tính accuracy.
- `wpa-Induction.pcap` được giữ làm ví dụ capture bị từ chối ở frame21, không phải demo thành công.

## Các trang SOC

**Tổng quan:** KPI và phân bố nhãn lấy từ kết quả đã lưu. Biểu đồ **Mẫu theo phiên** dùng số mẫu/thời điểm hoàn tất phiên; **Lưu lượng quan sát** chỉ có số đo từ Live/Replay. Khi chưa có dữ liệu, biểu đồ hiện lời hướng dẫn. Nhấp đúp phiên hoặc chọn **Mở phiên đã chọn** để xem kết quả.

**Giám sát Wi-Fi:** hai tab **Thu trực tiếp · LIVE** và **Phát lại · REPLAY** riêng biệt. Mở trang không tự đọc adapter hay thu gói. Nút **Đọc mạng & thiết bị** thực hiện chẩn đoán chỉ đọc. Live phải chọn đúng thiết bị/mạng, có quyền giám sát và chủ động Start. Đợt thiết kế này chưa nghiệm thu thu trực tiếp; đọc [Live guide](LIVE_MONITORING_GUIDE.md). Replay thêm capture đã có, chọn tốc độ rồi Start/Stop; dữ liệu luôn giữ nguồn Replay.

**Cảnh báo:** lọc nguồn/mức độ/trạng thái, chọn sự kiện để đọc bằng chứng và review. Chọn trạng thái xử lý, mức độ theo policy hoặc chỉnh thủ công, bổ sung ghi chú rồi **Lưu cập nhật**. Các trường tải trạng thái hiện tại và giữ nội dung đang sửa khi làm mới nền. Cảnh báo là sự kiện cần xem xét, chưa tự xác nhận tấn công.

**Lịch sử kết quả:** tìm trên backend, lọc nguồn/nhóm/chất lượng/thời gian và thứ tự mới/cũ, phân trang. Chọn một dòng để xem chi tiết hoặc lưu review thủ công. Thời gian bộ lọc dùng ISO8601 kèm múi giờ, ví dụ `2026-12-12T08:00:00+07:00`.

**Mô hình AI:** giải thích model đọc thông tin gì; bảng cột AWID/TShark dành cho phần kỹ thuật. Chỉ số dataset local chỉ hiện khi báo cáo khớp hash artifact. Ảnh huấn luyện lịch sử được ghi nguồn riêng, không phải độ chính xác trên Wi-Fi hiện tại.

**Báo cáo:** chọn phiên hoàn tất theo tên file → **Tóm tắt kết quả → CSV → Tạo báo cáo**. Chọn báo cáo mới trong bảng rồi **Lưu file về máy**. Bản tóm tắt có hai cột **Nội dung – Kết quả**: tên file, số mẫu, Bình thường/Flooding/Giả mạo/Chèn gói, mẫu thiếu dữ liệu/điểm thấp, số cảnh báo và nhận định. Dùng **Chi tiết kỹ thuật** để lấy CSV từng dòng với các mã gốc, hoặc **Cảnh báo chi tiết** cho dữ liệu sự kiện. PDF vẫn là tóm tắt sự kiện khi capability sẵn sàng. Tạo từ kết quả phân tích chọn đúng phiên; xóa báo cáo cần xác nhận. Xem [kết quả đề tài và cách đọc báo cáo](KET_QUA_DE_TAI.md).

**Cài đặt:** lưu theme/cỡ chữ; cấu hình ngưỡng điểm thấp, batch và số dòng/trang qua API hiện có. Không train lại model. Mục tài nguyên đọc dung lượng và giới hạn thực từ backend.

Bảng có ô **Tìm trong trang hiện tại…** và sắp xếp bằng tiêu đề cột; tìm kiếm này áp dụng cho trang đã tải. Bộ lọc phía trên và Trước/Sau truy vấn toàn bộ dữ liệu đã lưu. Tooltip cho biết giá trị đầy đủ khi cột bị thu gọn. Thông báo lỗi/đang chờ/không có kết quả xuất hiện trong giao diện.

## Đóng ứng dụng

Đóng cửa sổ để dừng WebSocket, worker và backend. Nếu còn tác vụ, ứng dụng hỏi có dừng rồi đóng hay không. Chờ dọn tài nguyên hoàn tất; không tắt cưỡng bức trong lúc ghi dữ liệu. Dữ liệu demo/kiểm tra của đợt thiết kế nằm trong `work/soc-redesign-20261212-154231/`, tách khỏi runtime sử dụng của bạn.
