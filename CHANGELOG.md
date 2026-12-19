# Thay đổi phiên bản 0.8.0

## Tinh gọn chín màn hình Qt · 16/12/2026

Đợt chỉnh giao diện trên nền `b9c583d` giữ nguyên trình khởi chạy, API, cách suy luận và định dạng xuất.

- Thu gọn các chỉ số và biểu đồ Tổng quan. Nền bảng chỉ nhấn mạnh dòng được chọn. Màu của nhãn biểu thị trạng thái.
- Gộp chọn tệp và kéo thả. Chuyển các lưu ý dài vào phần mở rộng, đặt nút giải thích ngay cạnh bảng, căn thẳng cột điểm và đóng góp TreeSHAP.
- Rút gọn biểu mẫu Giám sát và Phát lại. Trang Lưu lượng mạng mở thẳng bảng, có thể bật biểu đồ của cùng phiên.
- Lọc Lịch sử và Cảnh báo ngay khi chọn điều kiện. **Ctrl+F** chỉ tìm trong trang. Ẩn biểu mẫu xử lý khi chưa chọn dòng và tách thông báo tự động khỏi ghi chú người dùng.
- Hiển thị mã và nhãn lớp theo cột. Báo cáo thu gọn các thao tác chưa dùng. Cài đặt tách ba thẻ và chỉ hiện nút lưu, hủy khi có thay đổi.

## Nâng cấp desktop trong thư mục làm việc ngày 16/12/2026

Mốc đối chiếu của đợt này là `1f55f0b`. Giữ nguyên số phiên bản và hai pickle. [Bảng bàn giao](DESKTOP_HANDOVER.md) liệt kê các tệp theo từng trang và bằng chứng cục bộ.

- Sắp xếp lại chín trang Qt, tách trạng thái dịch vụ khỏi mô hình, nguồn và phiên. Thêm cảnh báo dữ liệu cũ, bộ lọc co giãn, điều hướng từ các bộ đếm.
- Tách hộp thoại giải thích dùng chung, đối chiếu mã mẫu và phiên. Thêm đường từ ma trận tới các dòng, từ TreeSHAP tới tóm tắt cùng phiên. Lọc nhiều lớp và cảnh báo cần xem trước phân trang. Giữ ghi chú đang sửa theo mã cảnh báo.
- Giữ riêng Live và Replay, kiểm tra nguồn khi đổi thiết bị hoặc đổi phiên, mở đúng tab mạng. Thêm tóm tắt AI và mạng, tùy chọn ẩn định danh trên bản trình bày và bảo vệ tệp đích.
- Tách đánh giá theo nguồn, chẩn đoán và lưu thiết lập theo nhóm. Bổ sung trường và tham số API tùy chọn, không đổi lược đồ SQLite.

## Ghi chép các đợt trước

So với mã gốc `bc1b46b` và các tệp cục bộ đã có lúc bắt đầu. Các sửa đổi nằm trong thư mục làm việc. Chưa tạo commit hoặc đẩy lên kho từ xa.

## Phân tích file ngoại tuyến

- Thêm bước xem trước chung cho PySide6 và web, nút bắt đầu riêng và bảng 67 đặc trưng. Tự nhận diện AWID, cột `feat_N` và trường TShark theo nội dung.
- Dùng một bản sao tạm có thời hạn, xác minh SHA-256 và kiểm tra toàn bộ các lô khi chạy. Tăng mặc định CSV từ 32 lên 384 MiB mỗi tệp. Giữ giới hạn capture, Live, Replay, lịch sử và báo cáo.
- Bổ sung FP/FN mỗi lớp, tách mẫu thiếu dữ liệu và số sự kiện sau khi gom. [Danh sách tệp và hợp đồng dữ liệu](FILE_ANALYSIS.md) mô tả phạm vi bản nâng cấp này.

## Hành vi mới

- Tách phân tích 802.11 và TCP/IP. Nhận PCAP/PCAPNG nhiều interface, hỗ trợ Managed, giữ Live raw theo phạm vi BSSID và Replay theo thời gian nguồn.
- Hiển thị giao thức, luồng, DNS, ARP, cấu hình bảo mật quảng bá, phạm vi giải mã, thiết bị, liên kết và sự kiện cùng bằng chứng. Thêm 13 quy tắc có ngưỡng điều chỉnh và tương quan trong phiên.
- Hỗ trợ TK ngoại tuyến trên Linux. Giới hạn lượt đọc có khóa theo AP và thiết bị, không nhận mật khẩu mạng.
- Thêm quy trình huấn luyện và kiểm tra mô hình luồng độc lập. Trạng thái ban đầu là `untrained`. Không tải dataset, không đưa mô hình thử vào kho vận hành.
- SQLite v5 lưu vector AWID và metadata chọn lọc. Màn hình lịch sử, chi tiết và TreeSHAP có thể dùng dữ liệu còn giữ sau khởi động lại.
- Xuất **CSV dữ liệu phân tích** 67 cột để nhập lại. Tách **CSV báo cáo** khỏi dữ liệu mô hình. Mở rộng PDF và Excel cho cả hai nhánh.
- Web và desktop có chế độ giám sát mạng, chọn nhiều tệp, tra cứu theo phiên, IP và luồng, cấu hình bộ phát hiện, trạng thái mô hình và cảnh báo thiếu dữ liệu.

## Lỗi tìm thấy trong quá trình kiểm tra

- CSV cũ chỉ chứa kết quả và tiêu đề trình bày, thiếu vector để phân loại lại. Bản mới xuất từ vector thực và kiểm tra đủ số mẫu, độc lập với phân trang lịch sử.
- Đã sửa lỗi 500 khi không có dữ liệu đánh giá AWID, hiển thị thiếu tập kiểm tra và trả HTTP 409.
- Đã sửa việc chọn mặc định phiên chỉ có Beacon khi có phiên TCP/IP phù hợp, tránh dùng lại hàng cũ khi đổi phiên và phân biệt xác minh thu gói với giải mã.
- Báo cáo loại cảnh báo Wi-Fi bị lặp do có thêm bản tương quan. Màn hình xuất chặn phiên không còn vector.
- Đã sửa trường hợp xóa ngay khi phản hồi tải tệp vừa hoàn tất. Dịch vụ chờ đóng tệp tối đa 250 ms trước khi bắt đầu giao dịch, vẫn chặn xóa tệp đang được tải.
- Giữ nguyên dependency, model, bộ tiền xử lý và lược đồ AWID. Dọn import không dùng và các tệp chạy thử tạm do quá trình kiểm thử tạo ra. Giữ các script, báo cáo, kết quả và mã nguồn cục bộ có sẵn.

## Danh sách tệp

Chỉ liệt kê tệp nguồn, kiểm thử và tài liệu của đợt nâng cấp. `tests/test_results_layout.py` đã có sẵn ở trạng thái chưa được Git theo dõi. Phần điều chỉnh trong tệp này cập nhật kỳ vọng phiên bản và kiểm tra cấu trúc sau migration. Các tệp không được Git theo dõi có sẵn khác được giữ nguyên. Ảnh, log và kho thử nghiệm trong `work/` không thuộc mã phát hành.

### Tạo mới (39)

- `./` [AI_MODEL_GUIDE.md](AI_MODEL_GUIDE.md), [ARCHITECTURE.md](ARCHITECTURE.md), [CHANGELOG.md](CHANGELOG.md), [DEMO_GUIDE.md](DEMO_GUIDE.md), [DETECTION_RULES.md](DETECTION_RULES.md), [DNS_ANALYSIS.md](DNS_ANALYSIS.md), [NETWORK_ANALYSIS.md](NETWORK_ANALYSIS.md), [TESTING_REPORT.md](TESTING_REPORT.md)
- `backend/app/api/` [network.py](backend/app/api/network.py)
- `backend/app/core/` [multilayer.py](backend/app/core/multilayer.py), [network_ai.py](backend/app/core/network_ai.py), [network_fields.py](backend/app/core/network_fields.py), [session_key.py](backend/app/core/session_key.py), [wifi_audit.py](backend/app/core/wifi_audit.py)
- `backend/app/core/network/` [__init__.py](backend/app/core/network/__init__.py), [dns.py](backend/app/core/network/dns.py), [flows.py](backend/app/core/network/flows.py), [packets.py](backend/app/core/network/packets.py), [rules.py](backend/app/core/network/rules.py), [stats.py](backend/app/core/network/stats.py)
- `backend/app/database/` [network.py](backend/app/database/network.py)
- `backend/app/services/` [network_report.py](backend/app/services/network_report.py)
- `backend/app/static/js/views/` [detectors.js](backend/app/static/js/views/detectors.js), [network.js](backend/app/static/js/views/network.js), [upload.js](backend/app/static/js/views/upload.js)
- `desktop/` [net_settings.py](desktop/net_settings.py), [network.py](desktop/network.py)
- `tests/` [network_fixtures.py](tests/network_fixtures.py), [test_csv_roundtrip.py](tests/test_csv_roundtrip.py), [test_multilayer_api.py](tests/test_multilayer_api.py), [test_network_ai.py](tests/test_network_ai.py), [test_network_core.py](tests/test_network_core.py), [test_network_parity.py](tests/test_network_parity.py), [test_network_reports.py](tests/test_network_reports.py), [test_network_ui.py](tests/test_network_ui.py), [test_session_key.py](tests/test_session_key.py), [test_ui_roundtrip.py](tests/test_ui_roundtrip.py), [test_wifi_audit.py](tests/test_wifi_audit.py)
- `training/` [network.py](training/network.py)

### Chỉnh sửa (49)

- `./` [HUONG_DAN_CHAY.md](HUONG_DAN_CHAY.md), [README.md](README.md)
- `backend/app/api/` [schemas.py](backend/app/api/schemas.py)
- `backend/app/core/` [analysis_types.py](backend/app/core/analysis_types.py), [capture_file.py](backend/app/core/capture_file.py), [csv_analysis.py](backend/app/core/csv_analysis.py), [file_analysis.py](backend/app/core/file_analysis.py), [frame_view.py](backend/app/core/frame_view.py), [live_capture.py](backend/app/core/live_capture.py), [pcap_analysis.py](backend/app/core/pcap_analysis.py), [tshark.py](backend/app/core/tshark.py), [wireless.py](backend/app/core/wireless.py)
- `backend/app/database/` [queries.py](backend/app/database/queries.py), [schema.sql](backend/app/database/schema.sql), [store.py](backend/app/database/store.py), [threats.py](backend/app/database/threats.py)
- `backend/app/` [main.py](backend/app/main.py)
- `backend/app/services/` [capture_diagnostics.py](backend/app/services/capture_diagnostics.py), [evidence.py](backend/app/services/evidence.py), [jobs.py](backend/app/services/jobs.py), [pdf_report.py](backend/app/services/pdf_report.py), [recordings.py](backend/app/services/recordings.py), [report_summary.py](backend/app/services/report_summary.py), [reports.py](backend/app/services/reports.py), [storage.py](backend/app/services/storage.py), [streaming.py](backend/app/services/streaming.py)
- `backend/app/static/` [design.css](backend/app/static/design.css), [index.html](backend/app/static/index.html)
- `backend/app/static/js/` [api.js](backend/app/static/js/api.js), [app.js](backend/app/static/js/app.js), [charts.js](backend/app/static/js/charts.js), [pipeline.js](backend/app/static/js/pipeline.js)
- `backend/app/static/js/views/` [alerts.js](backend/app/static/js/views/alerts.js), [analysis.js](backend/app/static/js/views/analysis.js), [dashboard.js](backend/app/static/js/views/dashboard.js), [history.js](backend/app/static/js/views/history.js), [live.js](backend/app/static/js/views/live.js), [model.js](backend/app/static/js/views/model.js), [reports.js](backend/app/static/js/views/reports.js), [settings.js](backend/app/static/js/views/settings.js)
- `desktop/` [api.py](desktop/api.py), [design.py](desktop/design.py), [inspection.py](desktop/inspection.py), [presentation.py](desktop/presentation.py), [qt_app.py](desktop/qt_app.py), [qt_base.py](desktop/qt_base.py), [qt_pages.py](desktop/qt_pages.py), [wireless.py](desktop/wireless.py)
- `tests/` [test_results_layout.py](tests/test_results_layout.py)
