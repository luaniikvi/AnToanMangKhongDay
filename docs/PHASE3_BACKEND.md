# Phase 3 — Backend API & Database

Phase 6 mở rộng schema thành v3 và thêm policy cảnh báo, evidence lifecycle, tìm kiếm cùng CSV/PDF. Phần mô tả chỉ manual review/CSV dưới đây ghi lại phạm vi Phase 3; xem [hướng dẫn hiện tại](PHASE6_THREATS.md).

Backend local dùng FastAPI, Uvicorn, Pydantic, `sqlite3` chuẩn Python và WebSocket. Dùng lại engine và bộ phân tích Phase 1–2. Phase 4 bổ sung [giao diện SOC](PHASE4_FRONTEND.md); Phase 5 bổ sung [API/phần mềm Live và Replay](PHASE5_MONITORING.md) với kiểm chứng phần cứng riêng. Chính sách tự tổng hợp cảnh báo vẫn thuộc Phase 6.

## Chạy trên Windows

Tại `D:\AnToanMangKhongDay-main`:

```powershell
.\scripts\run_server.ps1
```

Hoặc dùng trực tiếp môi trường đã có:

```powershell
.\.venv\Scripts\python.exe -B scripts/serve.py
```

Mở dashboard tại `http://127.0.0.1:8000/`, health tại `/api/health`. Mô tả API JSON tại `/openapi.json`; không dùng Swagger/ReDoc qua CDN. Có thể đổi cổng bằng `--port 8080`, TShark bằng `--tshark "D:\Wireshark\tshark.exe"`. Dừng bằng Ctrl+C.

Launcher giữ cache/temp/bytecode trên D:, giới hạn thư viện tính toán ở 2 luồng, bind `127.0.0.1`, một worker, không reload. Không cần GPU, Administrator, Npcap hoặc truy cập cloud để phân tích file. Các thư viện web đã được bổ sung vào `.venv` hiện có; không di chuyển Python gốc. Phiên bản đã kiểm tra nằm trong `requirements-lock.txt`.

`--runtime-dir` chỉ nhận thư mục trong `runtime/` hoặc `work/` của project. Một OS file lock bảo vệ mỗi runtime khỏi hai server đồng thời. CLI Phase 2 cũng khóa runtime khi xuất vào thư mục reports mặc định; hãy dừng server trước khi dùng CLI vào cùng thư mục, hoặc chọn đầu ra khác. Không mở SQLite bằng một ứng dụng có transaction đọc kéo dài trong khi ghi: backend sẽ báo `database_busy` khi WAL chưa thể thu gọn.

## Upload và theo dõi phiên

API nhận **nội dung file trực tiếp trong request body**, với tên file ở query `filename`. Không nhận đường dẫn trên server, pickle, JSON flow hoặc multipart. Cách này stream thẳng xuống D:, tránh tạo thêm bản spool của multipart. UI Phase 4 dùng XHR gửi trực tiếp đối tượng File để hiển thị tiến độ byte mà không đọc cả file thành chuỗi/base64 trong JavaScript.

Ví dụ PowerShell dưới đây cần thay đường dẫn bằng file thật tương thích của bạn:

```powershell
$response = Invoke-RestMethod -Method Post `
  -Uri 'http://127.0.0.1:8000/api/analyze/csv?filename=AWID-mau.csv' `
  -ContentType 'text/csv' -InFile 'D:\du-lieu\AWID-mau.csv'
Invoke-RestMethod -Uri ('http://127.0.0.1:8000' + $response.job_url)
```

Để phân tích capture, dùng `/api/analyze/pcap?filename=wifi.pcapng`, content type `application/octet-stream` và file PCAP/PCAPNG có frame 802.11 thật. CSV chuẩn bị sẵn 75 cột cần query `csv_layout=features`; mặc định là AWID 2 positional. Quy tắc tương thích và giới hạn mapping giữ nguyên trong [Phase 2](PHASE2_ANALYZER.md) và [FEATURE_MAPPING.md](FEATURE_MAPPING.md).

Upload hợp lệ về transport trả **202** với `id`, `session_id`, `mode=offline`, `job_url`. Điều này xác nhận đã nhận job, chưa xác nhận file tương thích hoặc đã phân tích thành công. Poll job để biết `queued → running → complete/failed/cancelled`. Một phiên phân tích hiện chứa một job/file, dùng cùng UUID. Có thể hủy qua POST `/api/analysis/jobs/{id}/cancel`.

Tất cả mẫu đi qua bộ phân tích và mô hình thật. File không đúng AWID/802.11, thiếu tool, sai phiên bản TShark, trường mơ hồ hoặc lỗi inference làm job thất bại kèm mã lỗi. Không biến lỗi thành Normal. Dữ liệu thiếu giữ `insufficient_data`; score thấp giữ `low_confidence`. Score là giá trị phân loại chưa hiệu chỉnh, không phải xác suất mạng đã bị xâm nhập.

## API đã triển khai

| Method | Path | Chức năng |
|---|---|---|
| GET | `/api/health` | Model/service state, số byte SQLite/WAL/SHM, queue, upload, WebSocket |
| GET | `/api/model/info`, `/api/model/metrics` | Artifact/schema/checksum và metadata training có nguồn rõ ràng |
| POST | `/api/analyze/csv`, `/api/analyze/pcap` | Upload raw file, tạo job nền |
| GET | `/api/analysis/jobs`, `/api/analysis/jobs/{id}` | Danh sách phân trang, trạng thái/tiến độ/tổng kết/lỗi |
| POST | `/api/analysis/jobs/{id}/cancel` | Yêu cầu hủy, worker dừng và dọn tài nguyên |
| DELETE | `/api/analysis/jobs/{id}` | Xóa phiên đã kết thúc, bảo vệ report và alert chưa giải quyết |
| GET | `/api/analysis/sessions`, `/api/analysis/sessions/{id}` | Tra cứu phiên phân tích |
| GET | `/api/detections`, `/api/history` | Chi tiết đã giữ, phân trang, lọc job/lớp/mode/trạng thái/thời gian/severity |
| GET | `/api/dashboard/stats` | Số liệu từ các phiên hoàn tất còn lưu, timeline tối đa 300 điểm |
| GET/POST | `/api/alerts` | Danh sách/lọc và lập cảnh báo cần xem xét từ detection đã lưu |
| GET/PATCH | `/api/alerts/{id}` | Xem và cập nhật Open/Investigating/Resolved |
| GET/POST | `/api/reports` | Danh sách và tạo CSV từ chi tiết lịch sử đã giữ |
| GET | `/api/reports/{id}`, `/api/reports/{id}/download` | Metadata/phạm vi export và tải file |
| DELETE | `/api/reports/{id}` | Xóa report được chọn, không xóa khi đang download |
| GET/PUT | `/api/settings` | Lưu threshold, batch size, theme, page size; trả các resource limit chỉ đọc |
| WS | `/ws/events` | Thông báo trạng thái/tiến độ/job/alert/report có giới hạn |

Danh sách mặc định 50 hàng, `limit` 1–200, `offset` 0–1.000.000. Bộ lọc dùng tham số SQL, không ghép SQL từ input. Thời gian lọc cần timezone, ví dụ `2026-12-04T00:00:00+07:00`; backend chuẩn hóa UTC. `severity` trong lịch sử là mức do người xem xét gán cho alert liên quan; không tự suy diễn mức nguy hiểm từ score.

Ở bàn giao Phase 3, các endpoint capture/replay trả 501. **Phase 5 đã triển khai chúng** với chẩn đoán chỉ đọc, explicit Start/Stop, recorded sources và kiểm chứng frame riêng; hợp đồng hiện tại ở [PHASE5_MONITORING.md](PHASE5_MONITORING.md). `packet_rate` vẫn null khi không có phiên phù hợp, không dựng số liệu Live.

## Cảnh báo và lịch sử

Phase 3 cung cấp **cảnh báo do người dùng lập để xem xét**, `origin=manual_review`. POST alert yêu cầu detection ID, severity low/medium/high, title và note. Chỉ chấp nhận prediction không phải Normal, đủ confidence, thuộc job đã hoàn tất. Mẫu thiếu dữ liệu, low confidence, job tạm thời hoặc thất bại bị từ chối. Mỗi detection có tối đa một review alert. Không tự seed alert khi khởi động.

Luồng trạng thái: Open ↔ Investigating; cả hai có thể Resolved; muốn điều tra lại một alert Resolved phải chuyển về Open. Có thể sửa note/severity. Bản ghi vẫn mang provenance Offline; review alert không khẳng định cuộc tấn công đã được xác minh. Cơ chế tự tạo/aggregation/dedup/cooldown/severity theo chính sách ở Phase 6 chưa có.

Trong lúc job chạy, detection là **provisional**. Lịch sử và dashboard mặc định chỉ lấy job Complete. Có thể yêu cầu `include_provisional=true` để xem dữ liệu tạm với cờ rõ ràng. Job thất bại/hủy sẽ xóa chi tiết tạm, giữ metadata/lỗi; không biến phân tích nửa file thành thành công. Khi khởi động lại, job Queued/Running được đánh Failed `server_interrupted`, không tự chạy lại và không giữ chi tiết chưa xác nhận.

Mặc định giữ tối đa **20.000 detection đầu mỗi job**, **100.000 detection tổng**, **200 job**, chính sách tuổi **30 ngày**. Worker vẫn đọc/phân tích toàn bộ file và tính tổng kết/metrics từ toàn bộ đầu vào; không dừng inference tại giới hạn lưu chi tiết. `retained_rows`, `retention.omitted_rows` và policy chỉ rõ phần không lưu. Khi áp lực số job/hàng hoặc hết tuổi, xóa phiên hoàn tất cũ đủ điều kiện, tối đa 16 phiên/lượt. Phiên đang chạy, report và alert chưa Resolved được bảo vệ. Nếu các phiên được bảo vệ chiếm hết chỗ, giới hạn chi tiết vẫn có hiệu lực và hệ thống báo rõ thiếu chỗ/giảm lưu; không xóa chúng lén lút.

Dashboard tổng hợp trên **các phiên hoàn tất hiện còn lưu**, không phải số liệu trọn đời hay live traffic. Các tổng phân loại dùng toàn bộ summary của phiên, có thể lớn hơn số hàng chi tiết retained. Cache dashboard khoảng 1 giây để giảm CPU.

CSV report xuất **retained_detections**. Metadata `all_input_results_included=false` nếu input lớn hơn số hàng được giữ; không quảng bá report này là toàn bộ kết quả. File chỉ được công bố sau khi viết xong và metadata Ready đã được lưu. Download giữ pin; DELETE trong lúc download trả 409. Quota đầy trả lỗi, không tự xóa report người dùng đang cần.

## SQLite, queue và ngân sách

- `runtime/sentinel.sqlite3`: schema version 1, application ID riêng; từ chối database lạ thay vì ghi đè. Bảng analysis_sessions, analysis_jobs, detections, alerts, model_metadata, settings, reports; khóa ngoại và index theo phiên/thời gian/lớp/trạng thái.
- Một thread sở hữu connection ghi. Queue tối đa 32 yêu cầu / 4 MiB, một yêu cầu tối đa 1 MiB; mỗi transaction tối đa 512 detection. Read-only connections theo từng truy vấn ngắn, luôn đóng sau khi lấy một trang. Không giữ reader SQLite theo thời gian tải report/WebSocket.
- Mục tiêu/cổng chặn tổng SQLite + WAL + SHM là **200 MiB (209.715.200 byte)**. File chính được giới hạn khoảng **80 MiB** bằng `max_page_count`, chừa chỗ cho WAL/SHM; đây không phải cam kết chứa 200 MiB dữ liệu chính.
- Tắt cache spill trong transaction, truncate checkpoint trước lần ghi tiếp theo. Nếu reader giữ WAL không thu gọn được, từ chối ghi mới bằng `database_busy` thay vì tiếp tục làm WAL lớn lên. Kiểm tra byte thực, `journal_size_limit=0`, dùng incremental vacuum cho pages trống. Retention xóa hàng đi kèm kiểm thử việc giảm dung lượng file thật.
- Maintenance chạy ngoài event loop lúc startup và khoảng 30 giây/lần. Khi hết quota trả 507, khi writer/SQLite bận trả 503; không chuyển lỗi thành kết quả bình thường.
- Một worker phân tích, tối đa 3 upload/job được nhận cùng lúc. Metadata từng job tối đa 4 KiB và tổng 16 KiB. Chỉ giữ một chunk inference; engine nạp một lần, hai luồng CPU. Settings ảnh hưởng inference chỉ thay đổi khi không có upload/job, và được snapshot trong job.
- Upload CSV tối đa **32 MiB/file và tổng các bản tạm**; capture tối đa **64 MiB/file**, tổng bản capture đang giữ/đặt chỗ tối đa **500 MiB**. Có reservation cho Content-Length chưa ghi; stream không khai báo size đặt chỗ bằng giới hạn file. Quota tính cả file đang hoạt động và file `.part`.
- Upload idle timeout 30 giây, tổng 120 giây. Header/stream vượt giới hạn, disconnect, timeout hoặc lỗi sẽ dọn bản đang nhận. Không lưu payload packet trong SQLite. Bản upload được xóa sau job; file gốc của người dùng không bị chạm tới.
- Report tổng tối đa **100 MiB**, tối đa 200 report, một lượt export. Đếm file đang viết và các file đã có. Không ghi đè file trùng tên. Runtime namespace dành riêng cho ứng dụng; không đặt dataset/file cá nhân vào các thư mục quản lý.
- Tối đa 16 HTTP request đang xử lý trong app; các thao tác file/SQLite/inference chạy ở worker/offload, tối đa 4 thao tác I/O phụ trợ cùng lúc. Health không phải đợi inference chạy trên event loop.

Nếu ghi trạng thái kết thúc không thành công, job không được báo Complete: API đánh Failed, ghi `terminal_status_durable=false`, health Degraded và chặn nhận job mới. Sau khi khắc phục storage và restart, recovery ghi lại trạng thái Failed và dọn copy cũ. Không hứa durable success khi SQLite chưa commit.

## WebSocket và an toàn local

Kết nối `ws://127.0.0.1:8000/ws/events`. Mỗi kết nối nhận `hello`, server ID, sequence và yêu cầu `refetch_rest`. Events là tín hiệu cập nhật, **không phải log replay bền vững**. Client cần refresh REST sau reconnect hoặc `resync_required`. Sequence thuộc lần khởi động server hiện tại.

Worker coalesce các cập nhật trước khi publish khoảng 1 Hz: tối đa 32 event / 256 KiB pending, event tối đa 16 KiB. Tối đa 16 subscriber, mỗi người 8 message / 64 KiB. Subscriber chậm nhận `resync_required`, có bộ đếm drop; không báo đã nhận đủ mọi event. Send timeout 5 giây, heartbeat 15 giây. Client chỉ được gửi `ping` tối đa khoảng 1 lần/giây; lệnh capture, binary hoặc message trên 4 KiB bị đóng. Disconnect/shutdown hủy task gửi/nhận và gỡ subscriber.

HTTP/WS kiểm tra Host loopback và Origin theo cổng đã cấu hình; CORS chỉ cho origin local cụ thể. Không dùng wildcard. JSON request tối đa 16 KiB, upload được kiểm tra riêng; validate UUID, tên file, nhãn, số, pagination và fields lạ. API không cho đặt SQL, command, model path hoặc file path. Không tự nâng quyền hoặc cài driver. Server này có phạm vi local, không phải triển khai LAN/multi-user có đăng nhập.

## Kiểm thử

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase3-check
.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract
```

Các fixture/record/alert/event được dựng trong test đều được ghi rõ là contract, không phải traffic độc lập, ứng dụng telemetry thật hoặc chứng cứ tấn công. Có test tích hợp model thật + TShark thật, và probe Uvicorn/HTTP/WebSocket thật trên localhost. Probe chỉ tạo file, không phát gói lên mạng.

Số đo CPU/RSS/disk, checksum và kết quả cuối ở [PROGRESS.md](../PROGRESS.md). Dữ liệu có nhãn độc lập và cặp PCAP/AWID CSV vẫn còn thiếu; test phần mềm không thay thế đánh giá hiệu quả trên Wi-Fi thật. Không triển khai Phase 4–6 trong đợt này.

Tài liệu kỹ thuật dùng khi triển khai: [FastAPI lifespan](https://fastapi.tiangolo.com/advanced/events/), [WebSocket](https://fastapi.tiangolo.com/advanced/websockets/), [Starlette TestClient](https://starlette.dev/testclient/), [SQLite WAL](https://www.sqlite.org/wal.html), [SQLite PRAGMA](https://www.sqlite.org/pragma.html). Ghi checkpoint/giới hạn WAL là trách nhiệm của ứng dụng, không suy diễn `journal_size_limit` tự giới hạn WAL đang hoạt động.
