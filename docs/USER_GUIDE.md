# Sử dụng WiFi Sentinel AI

Mở `start.bat` để chạy cửa sổ desktop; không cần trình duyệt. Chọn **Phân tích file** để bắt đầu, dùng **A− / A+** để chỉnh chữ. Kết quả hoàn tất có tóm tắt, số mẫu và hướng dẫn; JSON chẩn đoán được chuyển sang tab **Thông tin kỹ thuật**. Xem [hướng dẫn desktop hiện tại](DESKTOP_GUIDE.md). Mở ứng dụng không bắt đầu capture; dữ liệu ở local. Các thao tác web được mô tả bên dưới là hướng dẫn tương thích cho giao diện cũ.

Trạng thái mới: [FINAL_AUDIT](../FINAL_AUDIT.md), [Live/USB guide](LIVE_MONITORING_GUIDE.md), [demo A/B](DEMO_SCENARIO.md), [giới hạn](LIMITATIONS.md). Raw802.11 hiện bật, blocker AX201 còn monitor_unsupported. Refresh giữ adapter còn tồn tại và tự đọc lại capability. CSV Replay/Pause/Resume/global report date-range chưa có; policy dùng cửa sổ cố định và storage caps chỉ đọc. Không dùng CONTRACT trong work/tests làm traffic thật hoặc efficacy.

## Hiểu đầu vào và kết quả

### Chọn Wi-Fi trong Live — cập nhật 07/12/2026

Mở **Live Monitoring** khi máy đang kết nối Wi-Fi. Ứng dụng đọc tên mạng từ Windows và tự điền BSSID khi chỉ có một kết nối; bạn không cần chạy CMD hoặc nhớ mã MAC. Nếu có nhiều kết nối, chọn đúng tên trong **Wi-Fi cần giám sát**. Nút **Đọc lại Wi-Fi** cập nhật kết nối hiện tại. Đây là phép đọc kết nối, không quét các mạng lân cận và không tự Start.

Chọn **Thiết bị thu Wi-Fi** riêng nếu dùng USB monitor; card đang nối Internet chỉ giúp xác định mạng đích. **BSSID và tần số — tùy chỉnh thủ công** dành cho trường hợp cần sửa hoặc Windows chưa cung cấp dữ liệu. Tần số có thể để trống, thời lượng mặc định60 giây. Đổi BSSID sẽ bỏ xác nhận quyền giám sát cũ; kiểm tra mạng và tick lại trước Start. Refresh interface giữ BSSID đã nhập thủ công; bấm Đọc lại Wi-Fi hoặc chọn tên mạng sẽ chủ động dùng lại BSSID từ Windows.

Nếu máy chưa kết nối hoặc Windows từ chối quyền đọc, giao diện báo rõ và mở tùy chọn thủ công. Một số Windows yêu cầu quyền Vị trí cho SSID/BSSID; app không bật quyền, đổi cấu hình hoặc nâng quyền tự động. Tự nhận diện mạng không chứng minh card có thể thu802.11: các blocker monitor/driver và xác minh frame thật vẫn áp dụng. Sau khi cập nhật code, dừng backend cũ, chạy lại start.bat và tải lại trang để có API mới.

- **Offline CSV**: CSV AWID 2 có 154 cột (hoặc 155 với nhãn cuối). Không nhận tự động AWID3/CIC/WSN hay CSV flow khác. Chỉ chọn schema 75 cột nếu file đã có đủ tên feat_N đúng artifact/thứ tự được kiểm tra.
- **Offline PCAP/PCAPNG**: file ghi gói tin trước đó. Cần frame 802.11/Radiotap đúng mapping; Ethernet/IP-only, capture trộn link type hoặc thiếu bytes cần thiết bị từ chối. TShark đọc file, không thu mạng khi upload.
- **Replay**: phát lại frame theo timestamp nguồn qua cùng extractor/model. Có provenance REPLAY; tốc độ 0.25–16×. Không chứng minh mạng hiện tại đang bị tấn công.
- **Live**: chỉ thu thụ động sau Start rõ ràng trên BSSID được cấp phép và hardware path phù hợp. Chẩn đoán chỉ đọc chưa chứng minh capture thành công; trạng thái chỉ xác nhận sau frame 802.11 thật.

Pipeline: dữ liệu -> kiểm tra cấu trúc/nguồn -> 75 đặc trưng -> preprocessing numeric/hex float32 gốc -> LightGBM -> chất lượng/score -> policy tổng hợp -> SQLite -> REST/WebSocket -> UI. Không điền số 0 tùy ý cho trường không thu được; thiếu thật giữ NaN. Mẫu hoàn toàn không quan sát được trả **Thiếu dữ liệu**, không có nhãn Normal hay score giả.

Normal/Flooding/Impersonation/Injection là nhãn model AWID. Score chưa được hiệu chỉnh, không phải xác suất mạng bị xâm nhập. Dự đoán thấp confidence và thiếu dữ liệu cần được đọc cùng độ phủ. Mô hình xuất phát từ AWID 2/WEP; chưa có bằng chứng hiệu quả cho WPA2/WPA3/nhà riêng.

## Tám trang

| Trang | Cách sử dụng |
|---|---|
| Dashboard | Làm mới, mở phiên/cảnh báo, xem biểu đồ và tổng các phiên hoàn tất. Live rate không có dữ liệu phải để trống; Offline/Replay/Live giữ nguồn riêng |
| Packet Analysis | Chọn/thả một file, chọn schema CSV, Phân tích file. Có tiến độ tải/xử lý, Hủy tải hoặc Yêu cầu hủy nếu còn hoạt động. Mở phiên, xem từng dự đoán, phân trang, mở lịch sử. Xóa có xác nhận và bảo vệ dữ liệu liên quan |
| Live Monitoring | Khám phá interface, chọn interface và xem bằng chứng. Nếu có blocker, Start bị chặn và hiện nguyên nhân. BSSID, tần số tùy chọn, thời lượng, quyền giám sát và ảnh hưởng monitor mode phải được kiểm tra trước Start. Stop chờ inactive và cleanup |
| Live Monitoring / Replay | Chọn PCAP/PCAPNG thật, Lưu nguồn Replay, chọn nguồn/tốc độ rồi Start Replay. Có Stop riêng; kết quả đang chạy là tạm, hủy không thành lịch sử thành công. Không chọn file CSV làm Replay |
| Threat Alerts | Tìm kiếm/lọc nguồn, nhóm, ưu tiên, trạng thái, bằng chứng, thời gian; mở sự kiện. Đọc mẫu, score/coverage, policy/provenance, lời khuyên, rồi lưu ghi chú/trạng thái/ưu tiên. Có audit và đánh dấu hoạt động mới sau review |
| Detection History | Tìm/lọc/phân trang, xem chi tiết frame/dòng, phiên và liên kết sự kiện thực. Kết quả tạm không lẫn với phiên hoàn tất |
| AI Model Insights | Metadata/checksum/thứ tự 75 feature/mapping và hình training đã lưu. Accuracy/F1 ở đây là lịch sử training, không phải số đo mạng hiện tại |
| Reports | Tạo CSV chi tiết hoặc CSV/PDF sự kiện từ phiên hoàn tất, lọc loại/phạm vi và tải xuống. PDF tối đa 30 sự kiện/40 trang, metadata ghi phần bị cắt; CSV phục vụ phạm vi đầy đủ còn lưu |
| Settings | Đổi ngưỡng low confidence, batch, Dark/Light Mode, số dòng/trang; Lưu/Bỏ thay đổi/Tải lại. Thiết lập áp dụng cho phiên mới, không train. Không lưu được khi pipeline đang hoạt động; xem quota chỉ đọc |

## Cảnh báo và độ trễ

Policy `wifi-triage-v1` chỉ xét dự đoán bất thường đủ chất lượng, score >=0.8, coverage >=0.2, tối thiểu 3 mẫu đủ điều kiện trong cửa sổ xác định. Nó gộp/deduplicate và đưa **ưu tiên review theo bằng chứng**, không tự xác nhận tấn công. Quy tắc đầy đủ ở [PHASE6_THREATS](PHASE6_THREATS.md).

Bằng chứng tạm khi chạy, hợp lệ sau hoàn tất, mất hiệu lực khi lỗi/hủy/khởi động lại. Hợp lệ nghĩa là xử lý hoàn tất. Review hỗ trợ Mở/Đang điều tra/Đã giải quyết và ưu tiên thủ công; hoạt động mới sau review được giữ riêng.

Live/Replay hiển thị độ trễ **đo thật bằng monotonic clock** sau khi có batch: Live bắt đầu từ complete PCAP record nhận qua pipe Dumpcap; Replay bắt đầu từ scheduler nhả frame. Mean/min/max tính toàn phiên, median/p95 trên tối đa 512 mẫu gần nhất; có số mẫu và số đo không hợp lệ. Không gồm độ trễ radio/driver hoặc thời gian chờ đủ bằng chứng tạo sự kiện. Không lấy timestamp file cũ trừ giờ máy để gọi là latency.

## Lưu trữ và thao tác kết thúc

Upload được xử lý theo chunk, một pipeline hoạt động; chi tiết tối đa 20.000/phiên và 100.000 lịch sử tổng. Summary vẫn phản ánh toàn đầu vào, hiển thị số chi tiết bị bỏ. Reports/lịch sử có phân trang và quota. Không xóa database/capture đang hoạt động bằng File Explorer. Đóng Live/Replay bằng Stop và chờ worker/tiến trình dọn xong rồi Ctrl+C server.

WebSocket tự kết nối lại và yêu cầu resync REST; khi mất backend UI thông báo dữ liệu có thể cũ, không dựng số liệu. Chỉ dùng local, không có cơ chế xác thực nhiều người dùng/LAN deployment trong bản này. Không tải model pickle từ nguồn lạ.
