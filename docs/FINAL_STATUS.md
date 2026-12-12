# Trạng thái ngày 12/12/2026

**Windows đã sẵn sàng cho demo Offline.** Mở `start.bat` để chạy desktop PySide6. Xem [kết quả và giới hạn](KET_QUA_DE_TAI.md), [hướng dẫn desktop](DESKTOP_GUIDE.md) và [đánh giá Offline](OFFLINE_REVIEW_20261212.md).

Linux và Live Monitor với AR9271 chưa được nghiệm thu trên phần cứng thật. Kết quả AWID Test chỉ áp dụng cho bộ dữ liệu đã đánh giá. Việc kiểm chứng trên lưu lượng độc lập vẫn còn mở.

---

## Bản lưu lịch sử cuối Phase 7 — 05/12/2026

**Snapshot lịch sử Phase7.** Audit sau đó có chẩn đoán mới (Npcap1.90/raw bật), sửa lỗi và số đo mới: [FINAL_AUDIT](../FINAL_AUDIT.md). Không dùng raw-disabled hoặc số test/số đo dưới đây làm trạng thái hiện tại.

Đã hoàn thiện phạm vi phần mềm local của Phase 7: hồi quy Phases 1–6, kiểm thử API/UI/lỗi/tài nguyên, đo latency có định nghĩa, tăng kiểm tra truy cập/file, launcher Windows và bộ hướng dẫn. **Nghiệm thu hiệu quả phát hiện độc lập và physical Live vẫn chưa hoàn tất** vì thiếu dữ liệu và giới hạn capture hiện tại. Đây không phải chứng nhận IDS sẵn sàng bảo vệ mọi mạng thực tế.

## Cách chạy bản web ngày 05/12/2026

Double-click `D:\AnToanMangKhongDay-main\start.bat`; mở `http://127.0.0.1:8000/`. Dùng môi trường sẵn có trên D:, một worker/hai luồng inference; không train, tự cài gói hoặc tự capture. Có `--no-browser`, `--port`, `--runtime-dir`, `--tshark`. Ctrl+C dừng server; Windows có thể hỏi kết thúc batch. Log xác nhận lifespan đã dọn xong, nhưng PTY/cmd vẫn có thể trả exit 1 do ngắt bàn phím; không khẳng định launcher zero-exit shutdown.

Tài liệu: [cài đặt](INSTALL_WINDOWS.md), [sử dụng](USER_GUIDE.md), [demo/báo cáo bảo vệ](DEMO_DEFENSE.md), [bổ sung dữ liệu](INDEPENDENT_VALIDATION.md), [mapping](FEATURE_MAPPING.md). Không có Git metadata/commit: project là bản giải nén; thư mục trùng bên trong được giữ nguyên.

## Phạm vi đã kiểm thử

| Thành phần/nhóm nút | Bằng chứng và phạm vi |
|---|---|
| Inference/75 feature | Model thật, thứ tự/classes/checksum, numeric/hex/NaN/float32 và legacy CLI parity; không gọi training/evaluate-and-save. Mapping đầy đủ có nguồn schema/dissector; empirical paired real-PCAP/AWID vẫn pending |
| CSV/upload | Schema AWID 154/155 và prepared 75; chunk/byte caps, labels, thiếu dữ liệu, lỗi/timeout/admission/cancel. Browser chọn/bỏ chọn, invalid/missing CSV; probe 24.000 dòng giữ 20.000 chi tiết, summary đủ đầu vào |
| PCAP/PCAPNG | TShark 5.0.0 thật đọc các byte CONTRACT 802.11; endian/container/truncation/field ambiguity/error/child cleanup; Ethernet bị từ chối. Browser PCAPNG 300 frame hoàn tất |
| Dashboard | Rỗng và có dữ liệu, Làm mới/liên kết/chart thật từ API, nguồn tách riêng; không số liệu mẫu. Browser quan sát 605 mẫu hoàn tất, 600 phân loại, 5 insufficient trong runtime riêng |
| Live controls | Discovery 6 interface, chọn Wi-Fi 2, đọc mode/link types/driver và dialog bằng chứng. Start/Stop vật lý không nhấn; Start bị chặn bởi chẩn đoán. Pipeline Start/Stop/restore/backpressure được test bằng process/driver double ghi nhãn CONTRACT |
| Replay controls | Upload nguồn thật qua endpoint trên fixture bytes; chọn source/speed, Start/Stop, provisional/valid/invalidated, rate/latency/WS; browser 0.25× dừng 73 frame, 16× hoàn tất 300; probe 3 chu kỳ ×500 frame |
| Alerts | Policy/dedup/window/priority/lifecycle/atomic rollback/recovery/retention automated; browser Live filter=0, reset, event 60 mẫu, review Investigating + note persisted/audit, evidence 15 mẫu mất hiệu lực khi hủy |
| History | Tìm kiếm/lọc thời gian/nhóm/nguồn/phiên và pagination automated; browser CONTRACT+Replay+Flooding, 1–50 -> 51–60/60 -> trước/reset, chi tiết insufficient và liên kết sự kiện |
| Reports | CSV chi tiết/sự kiện và PDF bounded, formula safety/scope/quota/download/delete/pin automated; browser tạo/tải PDF 84.699 byte, 2 trang; CSV 6.494 byte/1 event; lọc loại, Hủy tạo, hộp thoại xóa/giữ |
| Settings/insights | Save/validation/busy API; browser threshold/batch/page size/Dark-Light, lưu/bỏ nháp/tải lại; metadata/checksum/75 mapping/hình training có nhãn lịch sử |
| UI responsive/accessibility | Một Chromium: desktop 1280, tablet 768, mobile 390; document client/scroll 1265/1265, 753/753, 375/375; dialog 320/320. Menu mobile/Escape/focus và dialog close. Không thấy lỗi console trong vận hành bình thường |
| Reconnect/launcher | Backend dừng hiện mất kết nối; REST tự phục hồi dữ liệu/review sau restart. Cùng tab tại cổng 8478 tự nối lại WebSocket không reload. start.bat chạy thật từ cwd D:/, headless, custom runtime; --help và thiếu env/path có khoảng trắng test riêng |
| Security/error/quota | Exact local Host/port, Origin/Fetch-Site/WS, duplicate headers, upload/path/name/body/concurrency/SQL input, quota rollback, Windows junction thật không bị follow; graceful owned child cleanup/restart tests |

Kết quả nghiêm ngặt cuối: **265 passed, 2 skipped trong 133,27 giây**, không failure/error/warning; XML ở `work/phase7_junit.xml`. Hai skip cần đầu vào thật chưa có. Bộ 18 finalization cases bao gồm Replay latency, Host/header guards, junction Windows thật, CLI đánh giá/thiếu input, batch launcher và Ctrl+C path; suite còn lại hồi quy Phases 1–6. Model search `feat_153`/không khớp và CSV hợp lệ 120 dòng/low confidence cũng được kiểm tra thêm trong browser. Không suy luận efficacy từ số test pass. Nút hủy upload trên loopback quá nhanh để đảm bảo click ở đúng khoảng truyền trong browser; đường disconnect/cancel/error kiểm tra bằng API/contracts. Các nút xóa vĩnh viễn chỉ mở dialog rồi Giữ lại trong browser; thực thi/xung đột/protection được kiểm tra bằng API trên fixture cách ly. Không tuyên bố mọi tổ hợp trình duyệt/dữ liệu/nút đều đã nghiệm thu thủ công.

## Số đo thực cuối

Lệnh: `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --finalize`. JSON: `work/phase7_resources.json`. Một Uvicorn + model gốc + TShark; 24.000 CSV, 500 PCAP, 500 PCAPNG, 3×500 Replay, event/review/CSV/PDF/REST/WS. Browser/pytest khác đã dừng trước lượt đo cuối. Tất cả là byte CONTRACT không từng thu hoặc truyền trên Wi-Fi.

| Chỉ số | Quan sát |
|---|---|
| RSS đỉnh server + descendants, gồm TShark | 337.559.552 byte = **321,92 MiB**, dưới mục tiêu 1 GiB trong lượt này |
| RSS đỉnh cộng cả probe client | 382.603.264 byte = 364,88 MiB |
| Thời lượng / sampling | 31,911 giây / 20 ms; có thể bỏ lỡ peak rất ngắn |
| CPU server-tree quan sát | 30,141 CPU giây; 7,87% trung bình toàn máy; probe riêng 7,891 CPU giây |
| Health API khi có tải | 140 request; median 30,30 ms, p95 125,44 ms, max 146,52 ms |
| CSV 24.000 dòng | Submit -> terminal 12,796 giây; giữ 20.000 detail/4.000 bỏ detail có thông báo, summary 24.000 |
| PCAP / PCAPNG 500 frame | Submit -> terminal 3,948 / 0,585 giây; warm/cold probe TShark khác nhau, không benchmark so sánh định dạng |
| SQLite sau shutdown | 15.032.320 byte = 14,34 MiB; WAL/SHM=0; dưới target 200 MiB |
| Cleanup probe | Graceful exit0, 0 child còn lại, error=null, hai artifact hash không đổi |
| Project/env/work snapshot lúc đo, trừ data | 522.163.586 byte = 497,97 MiB; gồm bản trùng sẵn có |
| `.venv` / `work` lúc đo | 370,69 / 99,84 MiB; kiểm tra dung lượng cuối sau tài liệu ở `phase7_final_checks.json` |
| Wireshark có sẵn, tính riêng | 293.415.431 byte = 279,82 MiB |
| Project + Wireshark lúc đo | **777,80 MiB**, dưới ngân sách 3 GiB; không gồm base Python/system driver/font/browser |

Latency đo bằng monotonic clock, **không trừ timestamp file cũ với đồng hồ máy**. Trên mỗi lượt 500 frame Replay 2×: scheduler release -> prediction mean **284,62 / 294,05 / 294,65 ms**; release -> persisted result mean **306,19 / 332,85 / 386,34 ms**, p95 **564,41 / 564,91 / 776,58 ms**. Request Start -> policy hint đầu tiên khớp đúng session/job trên WS **1002,34 ms** (bao gồm khởi động, tích lũy bằng chứng, publish và client polling).

Đây là **latency ứng dụng Replay**. Live boundary đã được instrument từ complete record nhận qua Dumpcap pipe; chưa có số đo physical radio/driver hoặc thời điểm tấn công -> cảnh báo. Window policy cũng ảnh hưởng thời gian có đủ bằng chứng. Không khẳng định dưới 1 ms/batch từ hình gợi ý ban đầu. Median/p95 tối đa 512 mẫu gần nhất, mean/min/max toàn phiên; invalid timing không bị đổi thành số 0 giả.

Idle server-tree RSS sau ba lượt: 211.177.472 -> 216.195.072 -> 216.375.296 byte. Quan sát ngắn cho thấy tăng ban đầu và gần ổn định ở lượt 2–3, **không chứng minh không rò bộ nhớ khi chạy nhiều giờ**. Chưa đo browser RSS riêng hoặc Live tải dài. SQLite/capture/report quota đã test bằng ngân sách nhỏ/contract; không tạo 500 MiB capture thật để gọi là hardware load pass.

## Bảo mật và dependency

- Bind loopback, một worker, static Chart.js local, không auto-elevate/capture. Tăng kiểm tra Host đúng port, từ chối duplicate Host/Origin/Content-Length, giữ body/concurrency/WS byte caps; header CSP/nosniff/frame deny/same-origin resource/referrer/Permissions-Policy và API no-store, kể cả lỗi.
- Managed files chặn symlink lẫn Windows junction; unit test tạo junction thật trong work rồi chỉ gỡ entry link, không xóa target. Subprocess argument list/shell=False, query parameterized, raw upload không nhận đường dẫn server; không đổi protection/model format.
- `pip check` không có dependency hỏng. OSV querybatch kiểm tra 41 distribution/phiên bản đã cài, status complete, 0 published matches tại thời điểm kiểm tra. Chỉ gửi tên/phiên bản package công khai; không gửi mã nguồn/model/capture. Đây không phải pentest hay bảo đảm không lỗ hổng. Không cài/nâng/hạ dependency ở Phase 7.
- Cơ sở matching: [OSV API chính thức](https://github.com/google/osv.dev/blob/master/docs/api/post-v1-querybatch.md). Snapshot JSON có timestamp; kết quả có thể thay đổi sau này. Không có auth đa người dùng/TLS/LAN hardening; không public server trực tiếp.

## Các gate chưa thể xác minh

| Gate | Bằng chứng thiếu/nguyên nhân và bước tiếp |
|---|---|
| AWID Test đánh giá lại | File/archive/cache test không có ở các vị trí project dùng. Không tải thêm; status not_run, metrics=null. Sau này dùng evaluate_input.py trên file có sẵn |
| Dữ liệu độc lập / hiệu quả theo lớp | Người dùng xác nhận chưa có. Không có accuracy/F1/false alarm mới của mạng thật. Chuẩn bị provenance/nhãn/holdout theo INDEPENDENT_VALIDATION |
| Paired real feature parity | Chưa có PCAP và AWID CSV tham chiếu cùng frame. Schema/type/conversion tests pass chưa đủ mở gate thực nghiệm |
| Physical Live | Read-only 6 interfaces; Wi-Fi2 Intel AX201160MHz driver 23.120.0.3; Npcap running nhưng Dot11Support=0; WlanHelper chỉ báo managed, current EN10MB/DOCSIS, channel52. Blockers npcap_dot11_disabled/monitor_unsupported; không suy ra card vĩnh viễn không hỗ trợ. Chưa Start/capture/restore thật |
| Live latency/drop/channel/no-traffic thực | Không có capture path đã xác minh. Test double chỉ kiểm tra hợp đồng. Sau này cần adapter/driver/raw support phù hợp và mạng được phép; thay driver/cài Npcap là bước riêng ngoài nhiệm vụ này |
| WPA2/WPA3/nhà riêng và chạy dài | Model AWID2/WEP, chưa có dữ liệu/đánh giá đúng miền; probe khoảng 32 giây không thay kiểm thử chạy nhiều giờ |

Hai pickle giữ SHA-256 gốc:

```text
wifi_ids_lgbm.pkl   96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9
model_features.pkl 44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88
```

Mở app và demo phần mềm được; phần kết luận phát hiện tấn công trong triển khai thực tế cần các gate còn lại. Không có dữ liệu/cảnh báo dựng sẵn trong runtime mặc định; CONTRACT chỉ nằm dưới work/tests.

Ảnh chụp dung lượng cuối sau tài liệu: project + Wireshark **777.96 MiB**, work **99.97 MiB**. Tổng cleanup đã xác minh **244 file / 109.17 MiB**. Runtime mặc định không có phiên/kết quả/cảnh báo/report/source; các cổng kiểm thử đã đóng. Chạy start.bat để sử dụng.
