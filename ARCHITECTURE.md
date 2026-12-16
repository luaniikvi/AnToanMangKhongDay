# Kiến trúc WiFi Sentinel AI 0.8.0

## Phần giữ lại và phần mở rộng

Trong đợt nâng cấp desktop, `qt_app.py` giữ chín định danh trang. `qt_pages.py` ghép các trang và bộ lọc. `qt_base.py` cùng `design.py` quản lý truy vấn nền, phân trang, bảng, biểu đồ và hộp thoại. `sample_view.py` chỉ yêu cầu giải thích sau thao tác chọn mẫu. Cửa sổ kiểm tra mã mẫu, mã phiên và lựa chọn hiện tại trước khi hiển thị. `model_view.py` tách dữ liệu huấn luyện khỏi báo cáo đánh giá trùng mã băm.

API giữ các trường cũ. Lịch sử và dòng phân tích nhận thêm `flagged`, danh sách cảnh báo nhận `attention`, danh sách phiên nhận `network_only`. SQLite áp dụng điều kiện trước truy vấn tổng và phân trang. `incomplete_counts` cho biết số tổng hợp không đầy đủ ở phiên cũ. Báo cáo nhận `layout=ai_summary`, `redact_network` và tối đa một `detection_id`. Dịch vụ đối chiếu phiên và phiên bản trước khi dùng ví dụ. Không đổi lược đồ lưu trữ. Xem [phạm vi kiểm thử](DESKTOP_HANDOVER.md).

Backend FastAPI vẫn là nơi duy nhất phân tích và lưu kết quả. Desktop khởi động dịch vụ loopback bằng `desktop/runtime.py`. Web tải tài nguyên từ `backend/app/static/`. Hai giao diện cùng dùng API, SQLite, thư mục báo cáo và hàng đợi tác vụ. Không chạy hai backend với cùng kho dữ liệu.

Trước khi nâng cấp, bộ kiểm tra capture yêu cầu 802.11 hoặc Radiotap, mỗi lô cần kết quả suy luận AWID và CSV xuất chứa kết quả trình bày. Hàng lịch sử lưu điểm số và số lượng đặc trưng, thiếu giá trị đầu vào để phân loại lại. Bộ nhớ tạm phục vụ giải thích bị mất khi thoát ứng dụng. Phiên cũ được bảo toàn nhưng không thể suy ngược 75 giá trị từ một nhãn hay bốn điểm số.

Giữ nguyên `file_manager.py`, `feature_schema.py`, `awid_mapping.py`, `preprocessing.py`, `inference.py`, lược đồ AWID 2 và mô hình gốc. Tái sử dụng quy trình kiểm tra hash, hủy tác vụ, luồng ghi SQLite, phiên Live/Replay, chính sách cảnh báo Wi-Fi và giao dịch xóa tệp. Tách nhánh TCP/IP, trạng thái theo phiên, khóa TK, bảng truy vấn và mô hình luồng thành các mô-đun riêng.

## Luồng xử lý

```text
Desktop / Web → API loopback → giữ chỗ và xác minh nguồn
  CSV AWID 154/155 ──────→ chọn cột theo schema ─┐
  CSV feat_N ────────────→ xác minh header ──────┼→ float32 → AWID → vector + dự đoán
  CSV TShark 802.11 ─────→ ánh xạ trường đã biết ─┤
  PCAP / PCAPNG / Dumpcap → kiểm tra → TShark   │
     ├─ 802.11 gốc → kiểm tra trường → mapping ───┘
     ├─ Beacon / Probe Response → bảo mật quảng bá và độ phủ
     ├─ dữ liệu đọc được → thống kê, DNS, ARP, luồng, quy tắc
     └─ tệp có TK → lọc cặp AP–STA → TShark tách biệt → ghép lại đúng khung
                         ↓
             luồng đóng → Network AI khi sẵn sàng
                         ↓
        lưu bằng chứng → nhóm sự kiện → truy vấn / báo cáo
```

1. `capture_file.py` kiểm tra magic, byte order, biên khối, snaplen, link type, interface, số gói và kích thước trước khi phân tích. Từ chối khối bí mật giải mã PCAPNG. `tshark.py` đọc danh mục trường thực tế, bắt buộc đúng kiểu cho các trường cốt lõi và AWID khi nhánh này hoạt động. `network_fields.py` giới hạn trường tùy chọn.
2. `pcap_analysis.py` giữ thứ tự nguồn. `CaptureSession` trong `multilayer.py` quyết định nhánh cho từng khung. `auto` chỉ báo `hybrid` khi cả hai nhánh có dữ liệu. `wireless` yêu cầu khung raw hợp lệ và bỏ lớp IP. `network` bỏ suy luận AWID. Khi không có bằng chứng phù hợp, kết quả có thể là `insufficient`.
3. Các khung Wi-Fi đủ điều kiện dùng trường gốc. Lượt đọc mặc định tắt giải mã Wi-Fi, tách hồ sơ cá nhân và bỏ cấu hình TLS key log. Với TK hợp lệ, tiến trình có khóa chỉ nhận bản sao còn mã hóa lọc theo BSSID và địa chỉ phát/nhận. Phải khớp thời gian, địa chỉ, độ dài và số thứ tự trước khi dùng dữ liệu bổ sung. Lượt này không thay thế vector AWID. Xem [phạm vi và giới hạn TK](NETWORK_ANALYSIS.md#đọc-bổ-sung-với-khóa-phiên-được-cấp-phép).
4. `core/network/` duy trì bộ đếm theo phiên, luồng hai chiều, DNS và quy tắc. `network_ai.py` chỉ xét luồng đã đóng và đủ trường. `training/network.py` dùng chung hàm tạo vector 32 chiều. Thiếu model hoặc không đúng checksum sẽ vô hiệu hóa suy luận mạng. Quy tắc vẫn có thể phát hiện dấu hiệu.
5. `database/network.py` lưu từng lô, liên kết các dấu hiệu ở bước hoàn tất trong cùng giao dịch. Những dấu hiệu khác nhau cùng phiên, cùng interface và VLAN, cách nhau tối đa 30 giây giữa các lần quan sát liên tiếp có thể liên hệ qua luồng, IP nguồn, MAC nguồn, BSSID hoặc giao dịch DNS trên luồng đó. Mỗi nhóm giữ tối đa 64 tham chiếu. Mức ưu tiên lấy mức cao nhất. Không cộng điểm, không suy ra tác nhân hay xác nhận sự cố. Liên hệ chỉ qua BSSID có thể bao gồm nhiều máy.
6. `services/reports.py` xuất từ phiên hoàn tất. Dữ liệu AWID đi trực tiếp từ vector sang CSV. PDF và bảng thống kê dùng kết quả phiên cùng bằng chứng giới hạn, loại lần xuất lặp cảnh báo Wi-Fi đã phản chiếu sang nhóm sự kiện.

## Dữ liệu và giới hạn

SQLite v5 bổ sung các bảng bằng giao dịch nâng cấp. Cơ sở không rõ mã ứng dụng hoặc phiên bản ngoài vùng hỗ trợ bị từ chối.

| Bảng | Quan hệ và cách dùng |
|---|---|
| `analysis_sessions`, `analysis_jobs` | Tên hiển thị, nguồn, trạng thái, thông số khi chạy, thời điểm, tổng và phân bố. |
| `detections`, `wireless_observations`, `frame_networks`, `capture_networks` | Dự đoán AWID, các trường khung đã chọn và định danh mạng. Metadata nén liên kết 1–1 với dòng dự đoán được giữ. |
| `awid_vectors` | Khóa theo phiên và dòng cuối lô. Mỗi phần tử chứa số dòng nguồn và 75 số float32 little-endian, nén không mất dữ liệu. Phân trang theo dòng cuối, kiểm đếm toàn bộ trước khi công bố CSV. |
| `network_records` | Khóa chính `(job_id,kind,seq)`. Chín loại bản ghi JSON hợp lệ. Chỉ mục luồng và thời gian sự kiện. |
| `alerts`, `alert_actions`, `threat_state` | Chính sách Wi-Fi, thao tác rà soát và trạng thái gom bằng chứng. Bảng sự kiện mạng lưu ảnh chụp lúc kết thúc. |
| `model_metadata`, `network_config` | Phiên bản mô hình và tham số mặc định cho phiên kế tiếp. Không lưu khóa phiên. |
| `reports`, `replay_sources`, `session_deletion` | Vị trí bản sao do ứng dụng quản lý, nguồn dùng chung và nhật ký phục hồi xóa. |

Mỗi CSV tối đa 384 MiB theo mặc định, tổng dung lượng tạm 512 MiB. Mỗi capture tối đa 64 MiB. Lô ngoại tuyến tối đa 512 dòng. Live có hàng đợi 256 gói hoặc 4 MiB, lô tối đa 128 gói hoặc 2 MiB, thông báo số gói rơi ở hàng đợi. TShark chạy riêng từng lô Live, nên stream ID, RTT và phân tích truyền lại của TShark có thể gián đoạn qua ranh giới lô. Bộ gom luồng và DNS của ứng dụng giữ trạng thái xuyên lô. Dùng capture được phép và phân tích ngoại tuyến để đối chiếu.

Giới hạn mặc định gồm 20.000 dòng dự đoán chi tiết mỗi phiên, 100.000 dòng lịch sử, 200 phiên và 30 ngày theo chính sách dọn dẹp của kho. Vector AWID độc lập giới hạn dòng chi tiết, vẫn chịu hạn mức đĩa. Ngân sách SQLite gồm WAL/SHM là 200 MiB, riêng tệp chính tối đa 80 MiB. Kho capture 500 MiB và kho báo cáo 100 MiB. Khi đủ hạn mức có thể cần dọn phiên do người dùng chọn trước khi tiếp tục.

Mỗi phiên giữ tối đa 12.000 gói, 4.096 luồng, giao dịch DNS, liên kết và dự đoán mạng mỗi loại, 2.048 thiết bị và quan sát ARP mỗi loại, 2.000 sự kiện mạng và 1.000 nhóm. Ngân sách nội dung chi tiết là 16 MiB, tới 18 MiB khi ghi sự kiện mạng, chưa tính chỉ mục, ảnh chụp cảnh báo Wi-Fi và nhóm. Do đó một số bảng có thể ít hơn giới hạn dòng. Xem `retained`, `cardinality_limited`, `topology_limited`, `evicted_flows` và `rule_evictions`. Không suy rộng bảng chi tiết thành toàn bộ phiên.

Hủy hoặc lỗi sẽ loại dữ liệu tạm của phiên. Khi xóa, hệ thống chỉ xử lý bản sao trong kho quản lý, giữ nguồn Replay còn được tham chiếu, kiểm tra liên kết tệp và dùng nhật ký phục hồi. Tệp đã tải xuống ngoài kho thuộc quyền quản lý của người dùng. Trường DNS, IP, MAC, SSID và báo cáo có thể nhạy cảm. Giới hạn quyền đọc thư mục làm việc. Bản ghi PCAP được chủ động giữ cho Replay có thể chứa payload gốc.

## API dùng chung

| Thao tác | Đường dẫn |
|---|---|
| Kiểm tra rồi chạy | `POST /api/analysis/preview/{uuid}?filename=...&analysis_mode=auto` nhận nội dung nhị phân. `DELETE /api/analysis/preview/{uuid}` hủy. `POST /api/analysis/preview/{uuid}/start` chuyển bản tạm đã xác minh sang hàng đợi. Xem [vòng đời tệp](FILE_ANALYSIS.md). |
| Tải thân tệp nhị phân | `POST /api/analyze/pcap?filename=...&analysis_mode=auto`, `POST /api/analyze/csv?filename=...` |
| Tiến độ, lịch sử gọn, đổi tên | `GET /api/analysis/jobs/{id}`, `GET /api/analysis/jobs?session_list=true`, `PATCH /api/analysis/jobs/{id}` với trường `name` |
| Thống kê, bản ghi, bộ lọc | `GET /api/jobs/{id}/network` và `/{table}`. Có `limit` 1–200, `offset`, `q`, `sort`, `desc`, `ip`, `flow_id`, `protocol`, `response`, `category`, `source`, `severity`, `since`, `until`. |
| Mô hình và cấu hình | `GET /api/network/model`, `GET` hoặc `PUT /api/network/config` |
| Khóa phiên | `POST /api/network/keys` từ biểu mẫu cục bộ. Mã ngắn hạn dùng một lần trong header `X-Session-Token` của đúng lần upload. Không dùng query string hoặc ghi request ra log. |
| Báo cáo | `POST /api/reports`, `GET /api/reports/{id}/download`. Với CSV nhập lại dùng `format=csv`, `layout=analysis`, `scope=retained_detections` và `job_id`. |
| Xóa theo danh sách đã xác nhận | `POST /api/analysis/jobs/delete` với `ids`. Phiên đang chạy không bị xóa. |

Xem thêm [phân tích mạng](NETWORK_ANALYSIS.md), [DNS](DNS_ANALYSIS.md), [ngưỡng](DETECTION_RULES.md) và [đánh giá AI](AI_MODEL_GUIDE.md).
