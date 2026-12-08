# Phase 4 — SOC Dashboard

Phase 6 cập nhật Threat Alerts, Dashboard, Live/Replay, Detection History và Reports với policy thật, review và CSV/PDF. Những mô tả chỉ manual review/CSV ở tài liệu này là phạm vi lịch sử Phase 4; xem [hướng dẫn Phase 6](PHASE6_THREATS.md).

Giao diện HTML5/CSS3/Vanilla JavaScript chạy cùng FastAPI. Chart.js 4.6.2, icon SVG và mọi asset lưu local; không cần React, Node.js, Vite, build tool, font ngoài hoặc CDN. Model LightGBM hiện tại và pipeline Phase 1–3 giữ nguyên.

## Khởi động trên Windows

Trong `D:\AnToanMangKhongDay-main`:

```powershell
.\scripts\run_server.ps1
```

Mở **http://127.0.0.1:8000/**. Dừng bằng Ctrl+C. Có thể đổi cổng với `--port 8080`. Phải truy cập qua backend này để module JavaScript, API và WebSocket cùng origin; không mở trực tiếp `index.html` bằng `file://`.

Không cài thêm thư viện Python trong Phase 4. Dùng `.venv` trên D:, một Uvicorn worker, hai luồng inference. Không tự khởi động training/capture. Runtime thật mặc định vẫn trống; dữ liệu kiểm thử chỉ ở `work/phase4-*`.

## Các màn hình

| Trang | Nguồn dữ liệu và thao tác |
|---|---|
| Dashboard | Số mẫu, nhóm dự đoán, confidence thấp, thiếu dữ liệu, review alert, thời gian inference, dung lượng và phiên gần đây từ API. Timeline theo thời điểm hoàn tất phiên, không phải tốc độ gói Live. |
| Live Monitoring | Phase 5 bổ sung chẩn đoán, Start/Stop được cấp phép, Replay nguồn file, rate/score/queue và trạng thái phần cứng thật. Xem hướng dẫn Phase 5; current hardware vẫn có thể bị chặn. |
| Packet Analysis | Chọn/thả một CSV, PCAP hoặc PCAPNG; chọn schema CSV; gửi file, xem tiến độ tải và xử lý, yêu cầu hủy, mở phiên/kết quả và xem lỗi. Có xác nhận xóa phiên, backend vẫn bảo vệ report/alert liên quan. |
| Threat Alerts | Lọc và xem review alert; cập nhật trạng thái Mở/Đang điều tra/Đã giải quyết, severity thủ công và ghi chú. Không có tự tổng hợp cảnh báo Phase 6. |
| Detection History | Lọc phiên, lớp, chất lượng, Offline/Replay/Live, review severity và thời gian xử lý; phân trang; mở chi tiết score/coverage. |
| AI Model Insights | Artifact/checksum, bốn lớp, mapping 75 đặc trưng, tìm schema, cài đặt cho phiên mới và hai biểu đồ training gốc. Accuracy/F1 lịch sử không phải đánh giá mạng hiện tại. |
| Reports | Tạo CSV từ phiên hoàn tất, xem số chi tiết giữ lại/tổng input, tải hoặc yêu cầu xóa. Không có nút PDF giả; xuất PDF chưa được backend hỗ trợ. |
| Settings | Đọc/lưu threshold, batch, theme và page size; hiển thị giới hạn/dung lượng thật. Backend từ chối đổi khi có job/upload đang hoạt động. |

## Phân tích một file

1. Vào **Packet Analysis**, chọn file. UI kiểm tra loại/kích thước theo giới hạn backend; backend là nơi quyết định tính tương thích.
2. CSV mặc định cần AWID 2 gốc 154/155 cột; chỉ chọn schema 75 `feat_N` khi file có đủ header đúng thứ tự/hợp đồng. AWID3, CIC-Bell-DNS, WSN-DS hoặc CSV flow thông thường không tự tương thích với model này. Xem [mapping](FEATURE_MAPPING.md).
3. PCAP/PCAPNG phải chứa frame 802.11 phù hợp và có TShark tương thích. Ethernet/IP-only bị từ chối; phần mềm không tạo đặc trưng để bù cho dữ liệu sai.
4. Chọn **Phân tích file**. Xác nhận HTTP 202 chỉ nghĩa đã nhận job. Theo dõi trạng thái Hoàn tất/Thất bại/Đã hủy và mã lỗi thực tế. Tiến độ upload tính byte gửi; tiến độ phân tích do backend báo, có thể chưa xác định tổng.
5. Kết quả chỉ hiện sau khi job hoàn tất. Mẫu không quan sát được đặc trưng hiển thị **Thiếu dữ liệu**, không có class/score; score dưới ngưỡng hiển thị **Độ tin cậy thấp**. Score chưa hiệu chỉnh, không phải xác suất bị xâm nhập.
6. Mở biểu tượng xem chi tiết để đọc nguồn, timestamp, score từng lớp và độ phủ. Chỉ dự đoán bất thường đủ confidence trong phiên hoàn tất mới cho lập review alert. Normal/thiếu dữ liệu/confidence thấp không được dùng cho thao tác này.
7. Vào **Reports → Tạo báo cáo**, chọn phiên, xem phạm vi rồi tạo/tải CSV. Xuất chi tiết đang lưu, có thể ít hơn tổng mẫu đã phân tích. File gốc không bị thay đổi.

Thời gian hiển thị/lọc theo múi giờ trình duyệt. Timestamp nguồn của capture khác thời gian xử lý; CSV có thể không có timestamp nguồn. Ngưỡng/batch trong Settings áp dụng cho phiên mới, không sửa lại dự đoán đã lưu hoặc model artifact.

## Trạng thái, dữ liệu và tài nguyên

- UI không có mẫu số liệu khởi tạo. Không có input thì hiển thị empty state; giá trị không có là dấu `—`. Bốn số 0 do API trả cho database trống là số liệu thật.
- Dashboard tổng hợp các phiên hoàn tất còn lưu. Thiếu dữ liệu được đếm riêng; vì vậy tổng mẫu có thể lớn hơn tổng bốn lớp. Phiên thất bại không đóng góp kết quả tạm. Full-file summary và số chi tiết giữ/lược bỏ luôn tách biệt.
- Offline, Replay và Live có nhãn riêng. Packet rate chưa có giá trị khi chưa có Live. Không có frame/MAC/payload hoặc nguyên nhân lỗi driver tự dựng trong UI.
- WebSocket chỉ gửi hint; UI đọc lại REST có thẩm quyền. Coalesce khoảng một giây, reconnect tăng dần 1–30 giây, REST resync khi có kết nối mới, polling fallback. Ẩn tab thì bỏ cập nhật/render, mở lại thì đồng bộ.
- Khi backend dừng, banner báo dữ liệu có thể cũ và trạng thái mất kết nối; không thay thế bằng dữ liệu demo. Khi backend phục hồi, WebSocket/REST tự đồng bộ. POST/PATCH/DELETE không tự retry để tránh lặp thao tác.
- Phân trang tối đa 200 dòng theo backend, tối đa 300 điểm mỗi chart. Hủy request của route cũ, destroy Chart.js khi đổi trang, giới hạn ba toast, response/event limits và cleanup khi pagehide.
- Responsive sidebar, focus bàn phím, Escape đóng menu/dialog, bảng cuộn ngang và reduced-motion. Dark Mode mặc định; Light Mode lưu qua API, localStorage chỉ nhớ theme để giảm nháy lúc mở.
- File gửi trực tiếp bằng XHR, không chuyển toàn bộ thành JSON/base64. Báo cáo tải bằng liên kết streaming; không giữ Blob lớn trong UI. SQLite/capture/report quotas do backend Phase 3 thực thi.
- Script CSP chỉ cho self, Host/Origin/CORS loopback; không expose thư mục artifact, server path hay pickle. `style-src 'unsafe-inline'` cần cho style kích thước Chart.js/progress/màu, không cho phép inline script. Nội dung API/user đi qua DOM `textContent`, không chèn HTML.

## Mã nguồn và kiểm thử

- Shell: `backend/app/static/index.html`, `app.css`, SVG local.
- API helpers/router/charts/record UI: `static/js/`; mỗi trang tách module trong `static/js/views/`.
- Backend thêm static serving, root HTML và hai GET chỉ đọc `/api/model/insights`, `/api/model/visuals/{key}`. Ảnh dùng allowlist cố định; không nhận đường dẫn từ client.
- Chart.js UMD/MIT license và SHA-512/SHA-256 provenance ở `static/vendor/PROVENANCE.json`; lấy bản dựng sẵn từ npm registry chính thức, không cài Node/toolchain. Phạm vi license: [Chart.js](https://github.com/chartjs/Chart.js/blob/master/LICENSE.md).

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase4-baseline --junitxml=work/phase4_junit.xml
.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --frontend
```

Test API/static/security gồm phân phối asset, module graph, CSP/origin, vendor hash/license, chặn traversal/pickle, mapping thực và PNG gốc. UI được thao tác trong trình duyệt với runtime riêng `work/phase4-preview`; tất cả input tên CONTRACT là fixture hợp đồng, không phải traffic/attack thật. Bằng chứng và giới hạn ở [PROGRESS.md](../PROGRESS.md), `work/phase4_ui_checks.json` và `work/phase4_resources.json`.

## Phần vẫn chưa hoàn thành

Đây là bàn giao Phase 4. **Phase 5 sau đó đã bổ sung phần mềm Live/Replay** vào màn hình này; xem [PHASE5_MONITORING.md](PHASE5_MONITORING.md) để biết luồng hiện tại. Kiểm chứng Live trên phần cứng hiện tại vẫn bị chặn; Phase 6 tự tổng hợp cảnh báo, đánh giá dữ liệu độc lập và parity PCAP/AWID trên traffic thật vẫn chờ. Không xác nhận model phù hợp với Wi-Fi gia đình hoặc WPA2/WPA3 chỉ từ fixture hay metadata training.

## Nâng cấp giao diện 2026-12-08

Bản triển khai hiện tại, theme, kiểm thử và giới hạn máy hiện tại được ghi tại [UI/UX redesign](UI_UX_REDESIGN.md). Tài liệu Phase4 phía trên giữ lại phạm vi lịch sử; ứng dụng hiện có policy cảnh báo và CSV/PDF từ các phase sau.
