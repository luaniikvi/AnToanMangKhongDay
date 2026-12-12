# Kết quả đề tài: Xây dựng công cụ AI phát hiện tấn công trong mạng Wi-Fi

Ứng dụng đã có luồng **đọc dữ liệu Wi-Fi → xử lý đầu vào → phân loại bằng LightGBM → tổng hợp cảnh báo → lưu lịch sử → xuất báo cáo**, sử dụng desktop tiếng Việt. Phần Offline đã có kiểm tra chức năng thực tế; thu Wi-Fi trực tiếp còn chờ nghiệm thu phần cứng/lưu lượng được phép.

## Những nội dung đã làm được

| Nội dung | Kết quả hiện có |
|---|---|
| Tích hợp AI | Dùng mô hình LightGBM đã huấn luyện, kiểm tra thứ tự75 đầu vào, nạp một lần/process, dự đoán theo batch. Giữ nguyên hai artifact gốc |
| Phân loại | Bốn nhóm: **Bình thường, Flooding, Giả mạo, Chèn gói**; có điểm phân loại, đánh dấu điểm thấp và mẫu chưa đủ dữ liệu |
| Phân tích CSV | Đọc CSV AWID2 đúng cấu trúc154/155 cột hoặc75 cột theo schema; xử lý theo chunk, kiểm tra dữ liệu và giữ nhãn đối chứng ngoài đầu vào dự đoán |
| Phân tích PCAP/PCAPNG | Trích xuất thông tin qua TShark, kiểm tra Wi-Fi802.11/Radiotap và từ chối capture không tương thích; đã chạy các PCAP công khai đã lưu |
| Cảnh báo | Tổng hợp các mẫu đủ điều kiện thành sự kiện, mức độ ưu tiên, trạng thái xem xét/đã xử lý, ghi chú và bằng chứng |
| Lịch sử | Lưu SQLite, tìm kiếm/lọc/sắp xếp/phân trang, mở lại phiên và giới hạn lưu trữ |
| Phát lại | Replay PCAP theo timestamp, điều chỉnh tốc độ, Start/Stop; giữ nguồn Replay riêng |
| Dashboard | Số mẫu, phiên, phân bố nhãn và cảnh báo từ dữ liệu thật; lưu lượng quan sát lấy từ Live/Replay, trạng thái rỗng khi chưa có dữ liệu |
| Desktop | Tám màn hình, Dark/Light, sidebar thu gọn, kéo thả, dialog file đồng bộ, thông báo/tiến độ và sửa lỗi nhảy khi làm mới |
| Báo cáo | CSV tóm tắt tiếng Việt, CSV kỹ thuật từng dòng/sự kiện, PDF tóm tắt cảnh báo; quản lý tạo/lưu/xóa theo quota |
| Cài đặt/vận hành | Ngưỡng điểm thấp, batch, số dòng/trang, theme/cỡ chữ; dịch vụ local loopback, một worker, giới hạn hàng đợi/lưu trữ và đóng dịch vụ cùng cửa sổ |

Mã tương ứng: [inference](../backend/app/core/inference.py), [phân tích file](../backend/app/core/file_analysis.py), [streaming](../backend/app/services/streaming.py), [cảnh báo](../backend/app/database/threats.py), [lưu trữ](../backend/app/database/store.py), [báo cáo](../backend/app/services/reports.py), [desktop](../desktop/qt_pages.py).

## CSV bạn đang đọc là gì?

Bản **Chi tiết kỹ thuật** chứa một dòng cho mỗi mẫu còn lưu. Các cột chính:

| Cột | Ý nghĩa |
|---|---|
| `source_row` | Dòng CSV hoặc frame trong capture nguồn |
| `predicted_label` | Nhãn AI: normal/flooding/impersonation/injection |
| `class_id` | Mã0/1/2/3 của bốn nhóm trên |
| `prediction_score` | Điểm phân loại chưa hiệu chỉnh, không phải độ chính xác của hệ thống hay xác suất bị xâm nhập |
| `status` | Đã phân loại / điểm thấp / chưa đủ dữ liệu |
| `available_features`, `feature_coverage` | Thông tin về số trường đầu vào quan sát được; nhiều trường chỉ tồn tại ở một số loại frame |
| Các cột checksum/hash | Đối chiếu phiên bản model/schema, phục vụ truy vết |

Để đọc nhanh trong Excel, chọn **Báo cáo → Tóm tắt kết quả → CSV**, tạo rồi lưu. File mới có hai cột **Nội dung – Kết quả**, chữ tiếng Việt UTF-8 BOM. Nó trả lời: phân tích file nào, bao nhiêu mẫu, AI phân loại từng nhóm bao nhiêu, mẫu nào cần kiểm tra thêm và có bao nhiêu cảnh báo đã tổng hợp. Bản kỹ thuật cũ vẫn dùng để đối chiếu chi tiết; file đã xuất trước đây không bị ghi lại.

**Một mẫu được dự đoán bất thường không đồng nghĩa một cuộc tấn công đã xác minh.** Ví dụ trên file AWID demo1.000 dòng đã chạy:500 mẫu Bình thường,250 Giả mạo,250 Chèn gói,0 Flooding; policy tổng hợp thành các sự kiện. Đây là kết quả chức năng trên tập demo, không phải số cuộc tấn công vào mạng hiện tại.

Bản mẫu đã xuất thật: CSV tóm tắt (cục bộ, `work/readable-reports-20261212-180305/Bao_cao_tom_tat.csv`). Bộ kiểm tra API/cảnh báo/desktop/presentation của đợt này ghi tại thư mục bằng chứng (cục bộ, `work/readable-reports-20261212-180305/`).

## Phần còn chưa được nghiệm thu

- **Live thực tế:** đã có module, chọn thiết bị/chẩn đoán/Start/Stop và kiểm thử phần mềm. Chưa xác nhận đường thu Wi-Fi802.11 thực trên phần cứng hiện tại; giữ theo yêu cầu hoãn Live. Replay không thay cho nghiệm thu Live.
- **Hiệu quả trên mạng độc lập:** chưa có dữ liệu đối chứng độc lập phù hợp. Cặp PCAP/AWID cùng frame để đối chiếu trích xuất thực nghiệm còn thiếu.
- **Phạm vi mô hình:** AWID2 có bối cảnh thu thập riêng; chưa chứng minh hiệu quả trên mọi mạng WPA2/WPA3 hoặc mọi loại tấn công.

Đã đánh giá lại575.643 dòng trên bản AWID Test mirror: accuracy98,3233%, macro-F1 90,0812%; recall Flooding chỉ66,37%. Nguồn mirror/overlap Train chưa được xác minh độc lập. Đây là benchmark dataset, không phải kết quả Live hay cam kết hiệu quả trên mạng hiện tại. Chi tiết ở [đánh giá Offline](OFFLINE_REVIEW_20261212.md).

## Cách trình bày kết quả đề tài

“Đề tài đã xây dựng công cụ desktop tích hợp AI phân loại dữ liệu Wi-Fi, hỗ trợ CSV/PCAP, phát lại, tổng hợp cảnh báo, quản lý lịch sử và xuất báo cáo. Hệ thống đã được kiểm thử phần mềm và chạy thử trên dữ liệu AWID/capture có sẵn. Thu trực tiếp và đánh giá hiệu quả trên lưu lượng mạng độc lập là các phần cần nghiệm thu tiếp.”

Không tải/cài thêm phần mềm trong đợt chỉnh báo cáo này. Dữ liệu, cache/temp và bằng chứng mới nằm trên D:. Không train lại hoặc thay model; không thu mạng hay đổi driver.
