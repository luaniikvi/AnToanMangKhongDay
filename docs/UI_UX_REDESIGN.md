# Nâng cấp UI/UX — 2026-12-08

Ứng dụng chạy tại **http://127.0.0.1:8000/** hoặc khởi động lại bằng `start.bat`. Thay đổi trực tiếp trên frontend hiện có; không cần build, CDN, React, Node hay dịch vụ cloud.

## Phạm vi đã khảo sát

- `main.py`, `wifi_ids_pipeline.py`, `model.py`, `file_manager.py`: CLI và loader/preprocessing gốc. Không chạy training hoặc `evaluate_and_save()`.
- `backend/app/core/`: schema theo artifact, numeric/hex preprocessing, inference dùng chung, AWID mapping, CSV/PCAP, capture/latency và policy. LightGBM có 75 đặc trưng và bốn lớp Normal, Flooding, Impersonation, Injection. Không suy diễn Deauthentication/Evil Twin thành các lớp riêng.
- `backend/app/main.py`, `api/`, `database/`, `services/`: FastAPI, job worker, sqlite3, retention, reports CSV/PDF, read-only hardware diagnostics, Live/Replay và WebSocket. Không đổi API contract, database schema hoặc thuật toán.
- Toàn bộ các module `static/js/views/`, shell, API wrapper, records, UI helpers và Chart.js local: tám route hiện có được giữ nguyên.
- Tham chiếu roadmap, PROGRESS, hướng dẫn frontend, feature mapping, giới hạn và kiểm thử các phase trước. Làm tại root, không sửa bản sao lồng nhau.

## Thiết kế và triển khai

- `static/design.css`: token Dark Obsidian & Aurora / Light Porcelain & Deep Teal, serif headings, tabular numerals, layout bất đối xứng, phân cấp bảng và responsive. Màu chữ phụ Light được làm đậm hơn màu gợi ý để đạt tương phản. Monospace dùng font hệ thống cho ID, timestamp, schema, checksum và log.
- Noto Serif 400/500/600/700 lưu tại `static/vendor/fonts/`, khoảng 1,78 MB. SIL OFL và nguồn/hash được lưu kèm; ứng dụng không gọi Google Fonts lúc chạy.
- `theme-init.js` chạy trước stylesheet theo CSP, khôi phục theme local trước lần vẽ đầu. Nút Sun/Moon ở topbar đổi theme ngay, nhớ theo trình duyệt, không sửa cấu hình inference. Cài đặt vẫn lưu theme mặc định qua API hiện có; khi chủ động lưu, lựa chọn được áp dụng vào trình duyệt hiện tại.
- Sidebar tiếng Việt, SVG local, chỉ báo di chuyển theo route, hover icon, thu gọn trên desktop và drawer trên mobile. Thu gọn dùng chuyển động icon; không animate liên tục chiều rộng vùng làm việc để tránh reflow. Có tên truy cập/title khi thu gọn, Escape và focus trap drawer, sidebar đóng là inert.
- Dashboard giữ nguyên DOM của bộ đếm và canvas, chỉ thay các phần có dữ liệu đổi. Timeline là số mẫu theo thời điểm hoàn tất phiên, không gọi đó là tốc độ lưu lượng trực tiếp. Không có số AP/thiết bị/topology/radar khi backend chưa cung cấp inventory hoặc quan hệ thật.
- `pipeline.js`: mô tả Dữ liệu → Đặc trưng → Inference → Phân loại → Xem xét cảnh báo; trạng thái từ job thật. Backend chưa công bố thời gian của từng bước nên không giả tiến độ từng giai đoạn. Hoàn tất phân loại không đồng nghĩa đã có cảnh báo.
- Chart owner tái sử dụng instance, cập nhật dữ liệu tại chỗ, đổi màu axis/tooltip/dataset theo theme và tháo listener khi rời trang. Giữ giới hạn 300 điểm Live/Replay. Không thêm animation library/timer cho giao diện. CSS chuyển trang 220 ms, icon theme và signal chỉ khi Live running + capture_verified; giảm chuyển động theo `prefers-reduced-motion`.
- Model insights giữ metadata training gốc và thêm trạng thái chưa có dữ liệu đánh giá độc lập cho Accuracy, Precision, Recall, F1 và ROC. Không điền số đo thiếu bằng số minh họa.
- Một sửa header hẹp ở `api/guard.py`: bỏ token WebSocket IPv6 mà Chromium báo CSP invalid; giữ `self` và loopback IPv4/localhost đúng port. Không nới origin hoặc quyền truy cập.

## Kiểm chứng đã thực hiện

Bằng chứng máy hiện tại nằm trong `work/ui-redesign/` (local, không đưa dữ liệu vận hành lên Git).

| Kiểm tra | Kết quả / giới hạn |
|---|---|
| Edge headless dùng trình duyệt cài sẵn | 8 route × 4 viewport: 1440, 1024, 768, 390 px; không tràn ngang, không lỗi console/page. Light kiểm tra thêm cả 8 route trên desktop. |
| Theme / sidebar / bàn phím | Theme nhớ sau reload; thu gọn desktop; drawer mobile, Escape, inert; reduced motion tắt animation; không kiểm thử bằng screen reader. |
| Upload / kết quả / báo cáo | Kho riêng `browser-runtime` trên port 8011: CSV 75 cột toàn `?` → Thiếu dữ liệu, mở chi tiết, khóa lập review alert, tạo/tải CSV giữ `insufficient_data`. Đây là contract fixture, không phải traffic hay efficacy. Kho ứng dụng thật không được nạp fixture. |
| Error / empty / denied | File sai extension, khoảng thời gian đảo ngược, mất REST và thử lại; phản hồi 403 được chèn tại browser để kiểm tra hiển thị Permission Denied. Không xem phản hồi chèn là bằng chứng bảo mật backend. |
| Chart / lifecycle | Contract 300 lần update giữ cùng instance; màu đổi đúng theme; destroy giải phóng owner; dashboard giữ nguyên node khi refresh. |
| Test Python | Lượt đầu 68 passed / 4 failed. Lượt áp dụng: 68 passed / 4 deselected; chạy lại riêng frontend sau hoàn thiện: 14 passed. Không cộng các lượt trùng thành tổng mới. |
| Các ca chưa đạt | 2 ca PCAP + 1 ca Replay cần TShark phù hợp mapping (máy hiện tại 4.6.0, mapping yêu cầu 5.0.x); 1 ca harness launcher `cmd /c` với đường dẫn khoảng trắng và `&`. Không sửa driver/tool hoặc launcher trong phạm vi UI. |
| Tương phản token chữ | Tối thiểu trên nền/surface/sidebar: Dark 6,27:1; Light 4,72:1. Đã đo text, muted, accent và các màu trạng thái; không coi là audit WCAG toàn bộ. |
| Resource snapshot | Khoảng 24,28 s dashboard idle + 12 health request: backend RSS 188.071.936 → 188.444.672 byte (~179,7 MiB); CPU 0,1562 CPU-s; median health 14,48 ms, max 20,92 ms. Không đo CPU/RSS browser, peak capture hoặc inference latency trong lượt này. |
| Logical storage | 668.969.534 byte (~638 MiB) gồm project, venv, work/runtime ở thời điểm đo; loại Git/dataset/bản sao. Không gồm base Python hoặc công cụ capture cài ngoài project. |
| Live / Replay | Snapshot đều idle, 11 interface được liệt kê chỉ đọc. Không Start capture, không thay adapter/driver/Registry, không đánh giá vận hành nhiều giờ. |

Ảnh giao diện: `overview-dark.png`, `overview-light.png`, `compact-light.png`, `analysis-mobile-light.png` và `live-{width}.png`. Kết quả máy đọc được: `browser-results.json`, `interaction-results.json`, `light-validation.json`, `resources-accessibility.json`, `tests.xml`, `tests-final.xml`.

Playwright và greenlet được cài vào venv hiện có để kiểm thử, dùng Edge có sẵn; không tải browser hoặc thêm vào dependency runtime của sản phẩm. Dùng môi trường C: hiện có theo quyết định người dùng đã ghi trong PROGRESS; không di chuyển base Python hay tạo lại môi trường trên D: không khả dụng.

## Bảo toàn model và giới hạn còn lại

SHA-256 trước/sau không đổi:

- `wifi_ids_lgbm.pkl`: `96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9`
- `model_features.pkl`: `44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88`

Các thay đổi có trước trong TShark discovery, capture diagnostics, vendor line endings, test_final_audit, tài liệu Windows và PROGRESS được bảo toàn. Không train/download dataset, thay artifact, thêm alert giả, commit/push hoặc xuất bản. Khả năng phát hiện trên traffic độc lập, physical Live và độ ổn định nhiều giờ vẫn chưa được xác nhận trong đợt UI này.
