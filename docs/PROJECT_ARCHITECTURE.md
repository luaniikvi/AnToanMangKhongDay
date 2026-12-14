# Kiến trúc WiFi Sentinel AI

## Đường xử lý giữ nguyên

Người dùng mở shortcut Windows hoặc start.bat → scripts/desktop.py → PySide6/QSS → LocalRuntime → một Uvicorn trên địa chỉ loopback → FastAPI. Desktop dùng worker cho HTTP, WebSocket thông báo thay đổi. Giao diện web cũ và Tk vẫn là lựa chọn tương thích. Không yêu cầu cloud.

- Offline nhận CSV AWID 154/155 cột hoặc CSV đã chuẩn bị đúng 75 tiêu đề. Cột class nằm ngoài đầu vào. PCAP/PCAPNG phải qua kiểm tra cấu trúc, kiểu liên kết, TShark 5.0.x và giải mã WLAN hợp lệ.
- Replay đọc lại capture được đăng ký theo thời gian nguồn. Live chỉ bắt đầu khi người dùng chọn thiết bị, phạm vi được phép và nhấn Start. Dumpcap, Npcap và TShark có vai trò riêng. Không tự thay thế Live bằng Replay.
- FileAnalyzer và Streaming gọi chung InferenceEngine. file_manager giữ bộ đọc artifact và chuyển số/hex. FeatureSchema lấy thứ tự từ model_features.pkl, kiểm tra với booster. awid_mapping kiểm tra cột AWID và tên TShark theo schema đã lưu. Dữ liệu thiếu giữ NaN. Mẫu trống được loại khỏi đánh giá.
- SQLite có một luồng ghi, quota và phân trang. Phân tích từng lô, đi qua threat_policy trước khi cắt chi tiết theo giới hạn. Bản tải lên được dọn sau phiên. Báo cáo tổng hợp dùng toàn phiên, báo cáo từng dòng phụ thuộc số dòng còn lưu.

## Bổ sung trong các module hiện hữu

| Điểm nối | Trước | Sau |
|---|---|---|
| Sau khi chuẩn hóa | Chỉ trả kết quả dự đoán | Sao chép đúng 75 float32 theo thứ tự hiện tại vào bộ nhớ tạm của dịch vụ. Không thay đổi giá trị model đọc |
| Trình giải mã | Tập trường bắt buộc cho AI | Xác nhận kiểu của trường bổ sung trước khi đọc. SSID, địa chỉ, số thứ tự và cờ dùng riêng cho hiển thị. CSV dùng cột thực, không dựng lại gói |
| Phân tích | Tổng hợp một số chỉ số | Thêm weighted-F1, số đúng/sai/FP/FN. SQLite lọc trước khi phân trang. Qt gọi XAI theo ID khi mở mẫu |
| Kiểm tra Wi-Fi | Chi tiết dự đoán | Xem khung, thông tin điểm phát, địa chỉ quan sát được và biểu đồ theo phiên |
| Cảnh báo | Chính sách AI và review | Giữ chính sách cũ. Phân biệt điểm, nguồn, trạng thái xử lý, xác minh. |

## Hợp đồng bổ sung

- GET /api/detections/{id}/explanation chỉ cho phiên hoàn tất. Backend lấy chính vector từ cache theo phiên và dòng. Đầu ra một mẫu có 4 khối × 76 giá trị. Mỗi khối gồm 75 đóng góp và 1 nền. Kiểm tra kích thước, tính hữu hạn, tổng so với raw score và softmax so với bốn điểm đã lưu, dùng classes_ để ghép đúng nhãn. Chỉ xếp Top sau khi kiểm tra toàn bộ. Không tính SHAP đại trà.
- GET /api/detections và /api/history nhận expected_class_id, class_id, ascending và comparison gồm correct, wrong, fp, fn, flood_miss. SQL dùng tham số và biểu thức cố định. Dòng thiếu nhãn hoặc dự đoán không thuộc các tập đối chiếu.
- GET /api/analysis/jobs/{id}/wireless nhận section gồm frames, aps, devices. Tham số kind và q lọc khung. Mỗi trang tối đa 100 mục, chỉ một phép tổng hợp Wi-Fi chạy đồng thời ngoài event loop. Biểu đồ khung lấy thời gian nguồn, biểu đồ cảnh báo lấy thời gian tạo sự kiện tự động hợp lệ.
- Bộ nhớ dùng chung tối đa 20.000 mẫu và 24 MiB dữ liệu tuần tự hóa, chưa tính chi phí đối tượng Python. Bản ghi cũ nhất bị loại trước. Cache chứa đầu vào số và danh sách cho phép các trường mô tả, không chứa payload. Khi thiếu dữ liệu, mở lại tệp gốc. Việc thu hồi tự động lịch sử không cho phép truy xuất qua API các dòng đã mất.

## Đọc bằng chứng

Một cảnh báo có thể gộp nhiều dòng AI đánh dấu. Chỉ điều tra bổ sung có thể xác nhận sự cố. Xem [giới hạn](LIMITATIONS.md), [kiểm thử](TEST_REPORT.md) và [ánh xạ kiến thức](KNOWLEDGE_MAPPING.md).
