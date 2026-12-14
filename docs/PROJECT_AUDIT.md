# Kiểm toán WiFi Sentinel AI · 13/12/2026

## Trạng thái trước đợt nâng cấp

Đối chiếu 144 tệp của thư mục gốc và các cây backend, desktop, scripts, tests, docs bằng danh mục, SHA-256, cấu trúc Python và luồng gọi. Không dùng bản trùng. Đọc nội dung trích từ 300 trang bài giảng và hai tài liệu 6 trang trong BaiHoc, đặc biệt bảng nhận xét trang 4–6. Danh mục cục bộ ở work/wids-audit/inventory.json. Đây là rà soát cấu trúc và kiểm tra các đường chạy chính, không phải xác nhận mọi nhánh bằng thực thi.

| Hạng mục | Mức bằng chứng trước thay đổi | Khoảng trống hoặc xử lý |
|---|---|---|
| start.bat, scripts/desktop.py, Qt | Có cửa sổ, LocalRuntime và dịch vụ thật. Các lần khởi động đã ghi trong PROGRESS | Khởi động nguội có thể lâu. Tk và web tĩnh là giao diện tương thích |
| HTML/JS, Qt, API | Tám trang gọi API qua local client hoặc JS, WS cập nhật trạng thái | Chưa phát hiện nút giả trong đường phân tích. Chưa chạy lại toàn bộ tương tác web |
| file_manager, preprocessing, inference | Đã chạy 12 CSV demo, 400 dòng gồm nhiều dòng lặp, so theo từng tệp. Chuẩn hóa số/hex, NaN và thứ tự artifact | Không lưu đầu vào sau khi xóa upload. Thiếu giải thích cục bộ. Ảnh importance không giải thích một dòng |
| LabelMetrics và Qt | Có ma trận theo file, Precision, Recall, F1 trong backend. Màn hình model đọc đánh giá lưu riêng | Thiếu weighted F1, lọc lỗi trước phân trang và truy từ mẫu sai tới XAI. Phân loại sai giữa hai nhóm tấn công khác bỏ sót nhị phân |
| TShark và mapping | Hai PCAP mẫu 1.180 và 16 khung cho dự đoán. wpa-Induction.pcap bị từ chối ở khung 21. Kiểm tra schema và kiểu trường | Chưa có cặp PCAP/CSV chuẩn độc lập, thiếu bảng khung và tổng quan Wi-Fi. Không hạ điều kiện giải mã |
| Live và Replay | Có chẩn đoán, Start/Stop, hàng đợi, kiểm tra tần số và dọn tài nguyên trong streaming | Chưa xác nhận phần cứng. Replay không nghiệm thu Live. Xem TEST_REPORT |
| threat_policy và SQLite | Đọc chính sách wifi-triage-v1, phân phiên/nhóm, tối thiểu ba mẫu đủ điều kiện trong cửa sổ 100 dòng hoặc 10 giây | Không tìm thấy lý do đổi ngưỡng. Giao diện cần làm rõ nguồn, điểm và xác minh. |
| Báo cáo và lịch sử | Truy vấn có phân trang, bản ghi giới hạn, báo cáo tóm tắt và chi tiết có phạm vi khác nhau | Không tính ma trận toàn file bằng trang hiện tại. Bộ lọc thứ tự lịch sử gửi ascending nhưng API chưa nhận |
| Dữ liệu | Test mirror 280.706.676 byte khớp SHA-256 trong evaluation.json. Demo 05 minh họa bỏ sót. Demo 06 ghép lại mẫu | Không có Train tương ứng có provenance, checksum nhà phát hành, dữ liệu độc lập, log RADIUS hay đo phổ. Pipeline huấn luyện cũ có rủi ro chọn cột theo lỗi chuyển đổi Test. Không sửa mô hình |

## Thứ tự xử lý

1. Cố định kết quả đối chứng và kiểm tra pred_contrib trên cả bốn lớp. Lọc trước phân trang bằng SQLite, giữ metrics toàn file.
2. Tách metadata khung khỏi đầu vào AI. Kiểm tra Live chỉ đọc.
3. Gắn vào trang Qt hiện có, đối chiếu bài giảng, kiểm thử hồi quy và ghi kịch bản bảo vệ. Phân biệt kết quả thực thi, hợp đồng phần mềm và dữ liệu còn thiếu trong [báo cáo](TEST_REPORT.md).

Tham chiếu chéo [ánh xạ](FEATURE_MAPPING.md), [đánh giá Offline](OFFLINE_REVIEW_20261212.md), [độc lập](INDEPENDENT_VALIDATION.md), [Live](LIVE_MONITORING_GUIDE.md), [demo](DEMO_SCENARIO.md).
