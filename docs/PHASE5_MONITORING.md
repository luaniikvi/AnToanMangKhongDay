# Phase 5 — Live Wi-Fi Monitoring & Replay

Evidence lịch sử Phase5. Trạng thái phần cứng mới (raw802.11 bật) và hướng dẫn USB: [LIVE_MONITORING_GUIDE](LIVE_MONITORING_GUIDE.md), [FINAL_AUDIT](../FINAL_AUDIT.md).

Phase 6 đã tích hợp policy tổng hợp sự kiện, lifecycle bằng chứng và CSV/PDF vào các đường Live/Replay này. Các ghi chú dành riêng Phase 5 về manual review bên dưới là lịch sử; xem [hướng dẫn Phase 6](PHASE6_THREATS.md). Giới hạn phần cứng Live vẫn giữ nguyên.

Đã triển khai đường thu Live thật bằng Dumpcap, bộ trích xuất AWID hiện có và LightGBM gốc; Replay dùng file nguồn có timestamp. **Máy hiện tại chưa đạt kiểm chứng Live phần cứng.** Không tạo dữ liệu thay thế khi card/driver không đáp ứng.

## Khởi động

```powershell
cd D:\AnToanMangKhongDay-main
.\scripts\run_server.ps1
```

Mở `http://127.0.0.1:8000/#/live`. Mở app/đọc health/nhận diện interface không bắt đầu capture. Không cần Node, GPU, VMware, Kali hoặc dịch vụ cloud. Model/dataset không được train hay tải lại.

## Chẩn đoán thực tế trên máy này

Bằng chứng chỉ đọc: `work/phase5_hardware.json`, ngày 2026-12-04.

| Mục | Kết quả quan sát |
|---|---|
| Interface capture | 6 interface do Dumpcap liệt kê |
| Adapter Wi-Fi | Wi-Fi 2 — Intel(R) Wi-Fi 6 AX201 160MHz |
| Driver | Intel 23.120.0.3, Native Wi-Fi Driver |
| Npcap | Dịch vụ đang chạy, DLL có mặt; AdminOnly=0 |
| Raw 802.11 | **Dot11Support=0**, đang tắt trong cấu hình Npcap |
| WlanHelper `modes` / `mode` | **managed / managed**; chưa báo monitor trong stack hiện tại |
| Dumpcap `-L` ở chế độ hiện tại | **EN10MB, DOCSIS**, chưa có raw 802.11 |
| Frame 802.11 thực thu | **Chưa có**; không chạy capture/đổi mode trong quá trình phát triển |

`Dot11Support=0` là trở ngại cấu hình cụ thể. Danh sách link type managed không chứng minh card vĩnh viễn không hỗ trợ. WlanHelper hiện chỉ báo managed là bằng chứng của adapter/driver hiện tại; chưa kết luận sau khi thay cấu hình/driver.

Phương án xử lý:

1. Người dùng chấp thuận riêng việc cài/cấu hình Npcap để bật **Support raw 802.11 traffic (and monitor mode)**. Đây là thao tác driver hệ thống; ứng dụng không tự cài, sửa registry hoặc nâng quyền.
2. Nhận diện lại interface và kiểm tra lại modes/link types. Bật Npcap raw chưa đủ để khẳng định card hỗ trợ monitor.
3. Nếu vẫn chỉ báo managed, dùng adapter/driver có đường monitor/802.11 phù hợp hoặc Linux tương thích. Không bắt buộc máy ảo/Kali. Đường Linux là phương án bổ sung, chưa được kiểm chứng phần cứng ở lần này.
4. Chỉ khi sẵn sàng, người dùng chọn đúng mạng được phép và bấm Start. Capture chỉ được xác nhận sau khi giải mã được frame 802.11 thật.

Đọc chẩn đoán mà không capture:

```powershell
.\.venv\Scripts\python.exe -B scripts/diagnose_capture.py
.\.venv\Scripts\python.exe -B scripts/diagnose_capture.py --interface-description "Wi-Fi 2"
```

Lệnh đầu liệt kê; lệnh sau kiểm tra đúng mô tả interface. Output mặc định ở D: `work/phase5_hardware.json`. Không có cờ Start, cài driver hoặc đổi mode trong script này.

## Luồng Live

```mermaid
flowchart LR
  A[Người dùng Start + BSSID được phép] --> B[Kiểm tra khả năng chỉ đọc]
  B --> C[Dumpcap thu thụ động liên tục]
  C --> D[PCAP record queue có giới hạn]
  D --> E[Batch tạm + TShark + mapping AWID 75]
  E --> F[LightGBM dùng chung]
  F --> G[SQLite + WebSocket hints + Dashboard]
```

- Chọn interface. Nhập **BSSID** của mạng được phép; không nhập SSID thay MAC. Ứng dụng không quét các mạng xung quanh.
- Chọn thời lượng 1–600 giây; mặc định 60. Tần số mong đợi, nếu nhập, chỉ dùng đối chiếu Radiotap. Ứng dụng không tự đổi/hop kênh.
- Xác nhận quyền giám sát và ảnh hưởng monitor mode. Start có thể làm adapter mất kết nối AP; loopback/local UI vẫn hoạt động. Nên có adapter riêng khi cần duy trì kết nối mạng.
- `POST Start → 202` chỉ xác nhận đã nhận phiên có ID để Stop; chưa xác nhận hardware hoạt động. Kiểm tra khả năng và tool chạy trong worker; Stop có hiệu lực cả trong bước chuẩn bị.
- Dumpcap dùng capture filter `wlan host <BSSID>` đã kiểm tra định dạng, ghi PCAP liên tục vào pipe; không có phát gói/injection/deauth/jamming. Cấu hình `-I` chỉ dùng sau Start được cấp phép, không dùng khi nhận diện.
- Queue nhận **record hoàn chỉnh**; chỉ chấp nhận link type 105/127. Dữ liệu Ethernet hoặc snaplen-truncated bị chặn trước inference. TShark tiếp tục xác minh decoded 802.11/malformed/field types rồi dùng đúng mapping AWID 2 đã có.
- Batch tạm giữ nguyên byte/timestamp của gói, trích xuất đặc trưng quan sát được; không gán feature thiếu bằng zero. Sau xử lý xóa bản batch. Mặc định không giữ payload dài hạn.
- `capture_verified=true` chỉ xuất hiện sau decoded frame 802.11; không xuất hiện vì liệt kê được interface, mode hỗ trợ hay header link type.
- Rate là gói thuộc bộ lọc BSSID quan sát trong khoảng đo thực, không phải toàn bộ lưu lượng mạng. Score/class đến từ model gốc, score chưa hiệu chỉnh. Đếm thiếu dữ liệu/low confidence riêng; dự đoán không phải kết luận tấn công đã xác minh.
- Bấm Stop với ID phiên hiện tại. Capture process bị dừng, complete records được xử lý nốt, pipe/reader đóng và mode trước được xác nhận/khôi phục khi đủ bằng chứng/quyền. Nếu không thể khôi phục, báo `manual_restore_required` và trạng thái lỗi; không tự nâng quyền.
- Windows terminate có thể cắt phần đuôi record đang viết. Chỉ complete record được đưa vào model; số byte đuôi quan sát bị bỏ được ghi riêng. Không đệm dữ liệu giả. Kernel/driver drops chưa đo được để `null`, không báo 0 giả.
- Khi ứng dụng/driver lỗi hoặc không quan sát gói trong startup timeout, dừng và lưu nguyên nhân/evidence. Im lặng không đủ chứng minh sai kênh: `no_observed_traffic` giữ nguyên các khả năng chưa xác định. `wrong_channel` chỉ dùng khi có tần số thực được giải mã khác yêu cầu.

Không tự khởi động lại capture sau crash. Nếu hệ điều hành/app bị dừng bất thường, cần kiểm tra trạng thái adapter thủ công. Dumpcap có giới hạn thời lượng riêng; không có capture vô hạn ẩn.

## Replay bằng nguồn đã ghi

1. Trong Live Monitoring, **Chọn file capture → Lưu nguồn Replay** để sao chép PCAP/PCAPNG đã có vào kho quản lý. Cần frame Wi-Fi phù hợp, không phải CSV hoặc PCAP Ethernet. File gốc giữ nguyên.
2. Hoặc chủ động bật **Lưu nguồn PCAP cho Replay** trước khi Start Live. Chỉ phiên thu hợp lệ mới công bố nguồn đã lưu; metadata nối với capture session. Tùy chọn này tắt mặc định.
3. Chọn nguồn, tốc độ 0.25×–16×, bấm Start Replay. Frame đi theo timestamp nguồn/speed; nhịp thực còn chịu độ trễ xử lý. Không sửa timestamp hay nén khoảng trống âm thầm. Giới hạn phiên 600 giây; nguồn dài hơn có thể cần tăng tốc trong giới hạn hoặc dừng có lý do.
4. Backend kiểm tra hash/size khi mở nguồn và sau Replay, kiểm tra từng frame, thứ tự/timestamp đơn điệu và mapping. Sai kiểu link, source thay đổi, thời gian bị lùi, malformed hoặc quá hạn đều làm phiên thất bại.
5. Score, category, source frame/time, rate theo từng cửa sổ và kết quả tạm cập nhật qua WebSocket/REST. Replay không đọc adapter, không thay driver/mode và không làm Live `capture_verified=true`.
6. Stop Replay hủy phần chưa hoàn tất; detail tạm bị loại khỏi lịch sử thành công. Replay chạy hết mới công bố Complete và cho xuất report/lập manual review từ detection đủ điều kiện.

Provenance:

| Nguồn | Nghĩa |
|---|---|
| `user_provided_capture` | File người dùng cung cấp; không tự chứng minh là traffic thật/độc lập |
| `application_live_capture` | Nguồn do đường Live của ứng dụng lưu, có capture job ID/evidence |
| Mode `replay` | Đang phát lại file; luôn tách với `live`/`offline` trong API, SQLite, dashboard và CSV report |

Không có file mẫu/dataset tải sẵn hoặc nguồn giả trong production. Fixture tên CONTRACT trong work/tests chỉ kiểm tra parser, scheduler, UI và model contract; chúng không phải traffic/attack thực tế. Kiểm chứng Replay bằng capture thực do người dùng cung cấp vẫn chờ dữ liệu phù hợp.

## Giới hạn mặc định

| Tài nguyên | Chính sách |
|---|---|
| Inference | Cùng model một lần/process, hai CPU threads; file jobs/Live/Replay loại trừ nhau |
| Live raw queue | 256 gói và 4 MiB; drop counter ứng dụng thực, không nhận là kernel drops |
| Batch | Tối đa 128 gói, 2 MiB input, flush khoảng 0.5 giây; engine còn áp dụng batch setting |
| Capture snaplen | 262,144 byte để giữ dữ liệu cần trích xuất; frame bị cắt vẫn bị từ chối |
| Capture buffer | Dumpcap 4 MiB; một capture process, một TShark decoder tại một thời điểm |
| Raw lưu mặc định | Chỉ queue và batch tạm; xóa sau xử lý |
| Nguồn ghi/upload | <=64 MiB/file, <=64 nguồn; chung quota capture 500 MiB kể cả active/reserved bytes |
| SQLite | 200 MiB gồm WAL/SHM; migration v1 → v2 thêm catalog, giữ lịch sử cũ |
| Detail | 20,000/session; tổng đếm vẫn tiếp tục khi hết ngân sách detail |
| WebSocket/UI | Hint được giới hạn/coalesce, REST có thẩm quyền, khoảng 1 Hz; 300 chart points, phân trang |

Quota đầy trả lỗi và dừng/admission-block rõ ràng. Không xóa âm thầm nguồn đã lưu, không ghi đè file gốc, không lưu payload trong SQLite. Bản ghi nguồn đang Replay được pin để chặn xóa. Phần raw không công bố thành nguồn hợp lệ khi phiên bị lỗi/hủy.

## API và lưu trữ

| Method | Endpoint | Vai trò |
|---|---|---|
| GET | `/api/interfaces` | Danh sách/công cụ/Npcap, chỉ đọc |
| GET | `/api/interfaces/{id}/capabilities` | Mode/link types/current state/evidence; `capture_verified=false` |
| POST | `/api/capture/start` | Body interface ID, unicast BSSID, `authorized=true`, `monitor_mode_ack=true`, duration/record/frequency options; trả 202 + session ID |
| POST | `/api/capture/stop` | Body `session_id` hiện tại, trả 202 Stopping |
| GET | `/api/capture/status` | Trạng thái, verified flag, rate, last prediction, queue/drop/evidence/restoration |
| POST | `/api/replay/sources?filename=...` | Raw binary PCAP/PCAPNG, trả 201 catalog metadata/hash; không nhận server path |
| GET/DELETE | `/api/replay/sources`, `/api/replay/sources/{id}` | Danh sách phân trang/xóa nguồn không active |
| POST | `/api/replay/start` | Body `source_id`, `speed`, `duration_seconds`; trả 202 |
| POST/GET | `/api/replay/stop`, `/api/replay/status` | Stop đúng session ID/trạng thái có provenance Replay |

Các endpoint history/job/report hiện có dùng lại cho cả ba mode. Detail đang chạy phải yêu cầu `include_provisional=true`; mặc định lịch sử chỉ gồm phiên hoàn tất. Manual review chỉ từ detection đủ confidence của phiên hoàn tất; policy tự tổng hợp/cooldown/severity tự động vẫn thuộc Phase 6.

Schema SQLite v2 thêm `replay_sources`; model artifacts không đổi. Sau restart, job chưa hoàn tất chuyển Failed/interrupted, detail tạm bị bỏ; catalog đã đăng ký giữ nguyên, chỉ file tạm/orphan thuộc namespace ứng dụng mới được dọn. Không resume tự động Live/Replay.

## Kiểm thử và bằng chứng

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase5-tests --junitxml=work/phase5_junit.xml
.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --frontend --streaming
```

- Regression baseline trước Phase 5: 185 passed, 2 skipped. Kết quả cuối và tài nguyên đo ở [PROGRESS.md](../PROGRESS.md).
- `work/phase5_hardware.json`: bằng chứng Windows chỉ đọc; không là capture thành công.
- `work/phase5_ui_checks.json`: thao tác UI thật với runtime riêng `work/phase5-preview`, source CONTRACT, không telemetry production.
- `work/phase5_resources.json`: Uvicorn/HTTP/WebSocket, model/TShark thật, các file CONTRACT và Replay scheduler; không đo browser RSS hay xác nhận hiệu quả/Live phần cứng.
- `work/phase5_artifacts_before.json` và kiểm tra sau: hai SHA-256 pickle giữ nguyên.
- Tests capture-pipe thay Dumpcap/driver bằng fixture **chỉ trong test**; không có fake adapter/model/prediction trong production. Test không mở mạng, tạo tấn công hoặc thay driver.

Physical Live acceptance, parity AWID/PCAP thật và đánh giá độc lập còn chờ. Metadata training hoặc fixture thành công không xác nhận độ chính xác trên Wi-Fi nhà riêng/WPA2/WPA3. Phase 5 không triển khai Phase 6 trở đi.

## Tài liệu gốc

- [Dumpcap options, monitor mode, pipe PCAP and buffer](https://www.wireshark.org/docs/man-pages/dumpcap.html).
- [Npcap raw 802.11, Dot11Support and WlanHelper](https://npcap.com/guide/npcap-devguide.html).
- [Npcap installation/privilege/raw 802.11 options](https://npcap.com/guide/npcap-users-guide.html).
