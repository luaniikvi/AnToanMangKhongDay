# Phase 6 - Threat Alert Engine, Detection History & Reports

Evidence lịch sử Phase6. Xem [FINAL_AUDIT](../FINAL_AUDIT.md) và [LIVE_MONITORING_GUIDE](LIVE_MONITORING_GUIDE.md) cho trạng thái phần cứng mới, không dùng raw-disabled cũ làm trạng thái hiện tại.

Phase 6 dùng đầu ra thật của inference engine hiện có để tổng hợp **sự kiện cần xem xét**. Một nhóm dự đoán bất thường không chứng minh tấn công đã xảy ra, danh tính thiết bị hay thiệt hại. Không train, thay model hoặc tạo dữ liệu/cảnh báo mẫu trong production.

## Chạy và sử dụng

```powershell
cd D:\AnToanMangKhongDay-main
.\scripts\run_server.ps1
```

Mở `http://127.0.0.1:8000/`. CSV/PCAP/PCAPNG tiếp tục đi qua bộ kiểm tra tương thích và mapping 75 đặc trưng hiện có. Mở app không bắt đầu capture.

1. Phân tích file trong **Packet Analysis**, phát lại capture đã lưu trong **Live Monitoring / Replay**, hoặc Start Live trên adapter/mạng đã được cấp phép và đáp ứng yêu cầu phần cứng.
2. Inference cung cấp score, category, chất lượng, frame/dòng và timestamp. Policy đọc các kết quả này một lần, kể cả khi đã hết ngân sách lưu chi tiết; không gọi model lần hai.
3. **Dashboard** và **Live Monitoring** hiển thị sự kiện thực từ REST, được cập nhật qua WebSocket. **Threat Alerts** có tìm kiếm, bộ lọc nguồn/nhóm/ưu tiên/trạng thái/cách tạo/bằng chứng/thời gian và phân trang.
4. Mở sự kiện để đọc số mẫu, cửa sổ, score/độ phủ, frame/dòng tham chiếu, mẫu bằng chứng, policy/model/provenance, khuyến nghị và lịch sử review. JSON chi tiết là mục mở rộng tùy chọn.
5. Chuyển Mở -> Đang điều tra -> Đã giải quyết, thêm ghi chú hoặc điều chỉnh ưu tiên. Muốn điều tra lại sự kiện đã giải quyết, chuyển về Mở trước. Có thể dùng lại ưu tiên policy sau khi đã chỉnh thủ công.
6. **Detection History** tìm theo file/nhóm/số frame/ID phiên, lọc theo chất lượng, nguồn, ưu tiên, thời gian và phiên. Các dòng có liên kết tới sự kiện thực đã tổng hợp. Mặc định chỉ xem phiên hoàn tất; kết quả đang chạy được ghi rõ là tạm.
7. **Reports -> Tạo báo cáo**: chọn phiên hoàn tất, định dạng và phạm vi; sau đó tải file local. Không có cloud hoặc frontend build step.

Live phần cứng trên máy đã kiểm tra vẫn bị chặn bởi Npcap `Dot11Support=0` và báo cáo driver chỉ có managed mode. Phase 6 không cài/sửa driver, nâng quyền hay thu mạng tự động. Xem [Phase 5](PHASE5_MONITORING.md) để xử lý bằng bước riêng được chấp thuận; Replay không thay thế nghiệm thu Live thật.

## Policy `wifi-triage-v1`

Đây là ngưỡng heuristic phục vụ review, chưa được tối ưu hoặc đánh giá trên dữ liệu độc lập. Score là đầu ra classifier chưa hiệu chỉnh, không phải xác suất bị xâm nhập.

| Quy tắc | Giá trị / ý nghĩa |
|---|---|
| Dự đoán đủ điều kiện | `status=predicted`, class Flooding/Impersonation/Injection, score >=0.80, độ phủ >=0.20 |
| Bắt đầu sự kiện | Ít nhất 3 mẫu cùng nhóm trong một cửa sổ cố định |
| PCAP/PCAPNG, Live, Replay | Cửa sổ 10 giây dựa trên timestamp nguồn, không dựa trên tốc độ xử lý/upload |
| CSV | Cửa sổ 100 dòng; không tạo timestamp, packet rate hoặc thời lượng mạng giả |
| Chống lặp | Gộp tiếp trong cùng phiên/mode/nhóm; chỉ tách episode sau khoảng im lặng của mẫu đủ điều kiện **lớn hơn** 30 giây nguồn hoặc 300 dòng CSV |
| Ưu tiên thấp | Đã đủ ngưỡng 3 mẫu |
| Ưu tiên trung bình | Peak đạt ít nhất 10 mẫu đủ điều kiện trong một cửa sổ |
| Ưu tiên cao | Cửa sổ thời gian nguồn đạt ít nhất 50 mẫu, score trung bình episode >=0.90, độ phủ trung bình >=0.50 |
| CSV | Ưu tiên tối đa trung bình vì thiếu bằng chứng thời gian mạng |
| Ưu tiên trong episode | Giữ mức cao nhất từng được bằng chứng hỗ trợ; lưu snapshot căn cứ khi nâng mức |

Cửa sổ là **cố định**, không phải rolling window. Mẫu nằm hai bên ranh giới cửa sổ có thể chưa đủ ngưỡng khởi tạo dù gần nhau. Sau khi đã mở episode, các mẫu đủ điều kiện tiếp theo trong khoảng gộp cập nhật cùng sự kiện. Mẫu đơn lẻ, Normal, low confidence hoặc thiếu dữ liệu không tự tạo cảnh báo.

Timestamp PCAP thiếu/không hợp lệ hoặc bị lùi không được sửa hay thay bằng thời gian xử lý cho policy. Số mẫu bị bỏ qua có trong thống kê policy của phiên. Replay còn có kiểm tra thứ tự timestamp riêng và sẽ thất bại nếu nguồn không hợp lệ. CSV dùng thứ tự dòng một cách minh bạch.

Không suy ra MAC/IP/thiết bị gửi từ `feat_N`. Nhóm chỉ trong phạm vi phiên và category. BSSID Live, nếu có, là phạm vi người dùng cấp phép, không phải kết luận thiết bị tấn công. Không gộp Offline/Replay thành Live; không khẳng định các nhóm dự đoán thuộc cùng một cuộc tấn công ngoài đời.

## Vòng đời bằng chứng và review

| Evidence status | Ý nghĩa |
|---|---|
| `provisional` | Phiên còn chạy; sự kiện có thể thay đổi hoặc mất hiệu lực |
| `valid` | Phân tích hoàn tất, bằng chứng dự đoán hợp lệ trong phạm vi đó; **không có nghĩa tấn công đã được xác nhận** |
| `invalidated` | Phiên lỗi, hủy hoặc bị ngắt khi restart; giữ snapshot và nguyên nhân, bỏ detail tạm khỏi lịch sử thành công |

Sự kiện mất hiệu lực không được tính là cảnh báo đang mở/cần xử lý trên dashboard. Review không thể biến bằng chứng mất hiệu lực thành hợp lệ. Snapshot vẫn phục vụ giải thích vì sao sự kiện từng được quan sát.

Trạng thái Mở/Đang điều tra/Đã giải quyết độc lập với trạng thái bằng chứng. Update tự động giữ ghi chú, trạng thái và ưu tiên đã được người dùng điều chỉnh. Mẫu mới sau khi giải quyết làm xuất hiện cờ **Có hoạt động sau review** và tăng số sự kiện cần xem xét; không lặng lẽ mở lại hoặc che mất hoạt động đó. UI gửi số mẫu đã hiển thị, nên mẫu tới sau khi mở form vẫn được đánh dấu chưa review.

Mỗi sự kiện giữ tối đa 20 thao tác gần nhất. Đây không phải kho audit bất biến đầy đủ. Các event đang mở và có bằng chứng còn hiệu lực được bảo vệ khỏi retention/xóa phiên. Xóa báo cáo trước và giải quyết sự kiện trước khi xóa lịch sử liên quan.

## CSV và PDF

| Định dạng / phạm vi | Nội dung / giới hạn |
|---|---|
| CSV `retained_detections` | Giữ hợp đồng CSV cũ: chi tiết dự đoán còn lưu, tối đa theo retention của phiên; nêu rõ không bao gồm mẫu vượt ngân sách detail |
| CSV `threat_events` | Toàn bộ sự kiện hợp lệ đã tồn tại tại mốc xuất của phiên; số mẫu, ưu tiên, review, mode, bằng chứng giới hạn, policy/model checksum và khuyến nghị |
| PDF `threat_events` | Tóm tắt nguồn/checksum/provenance, tối đa 30 sự kiện, ba mẫu bằng chứng mỗi sự kiện, review và khuyến nghị; giới hạn cứng 40 trang |

PDF không nhận phạm vi toàn bộ detail để tránh tạo tài liệu hàng nghìn trang. Metadata ghi `scope_items_total`, `scope_items_included`, `all_scope_items_included` và số trang; dùng CSV sự kiện nếu PDF bị giới hạn. Tổng mẫu của event vẫn bao gồm phần vượt giới hạn lưu detail, nhưng snapshot không chứa toàn bộ packet payload hay mọi feature vector.

Báo cáo dùng mốc rowid để loại sự kiện mới phát sinh sau khi bắt đầu xuất. Trạng thái review được đọc theo từng trang trong lúc xuất, **không phải snapshot giao dịch đồng thời**; có mốc bắt đầu/kết thúc trong metadata. Job có report được pin khỏi retention. CSV vô hiệu hóa ô text có tiền tố công thức spreadsheet; không chạy nội dung ghi chú.

PDF import ReportLab khi cần, dùng Arial hệ thống Windows hoặc DejaVu Sans trên Linux. Không tải/copy font hệ thống vào project. Nếu thiếu thư viện/font Unicode, API và UI báo chính xác PDF chưa sẵn sàng, CSV vẫn dùng được. Không có PDF giả mang đuôi `.pdf`, browser automation hoặc dịch vụ chuyển đổi bên ngoài trong sản phẩm.

## Kiến trúc và giới hạn

```mermaid
flowchart LR
  A[Model gốc: output thật] --> B[Batch quan sát có giới hạn]
  B --> C[sqlite3 writer transaction]
  C --> D[Policy state + membership + event evidence]
  D --> E[WebSocket hint có giới hạn]
  E --> F[Dashboard đọc REST]
  D --> G[Review / History / CSV / PDF]
```

- Dùng lại engine, extractor, worker, nguồn Replay và hàng đợi hiện có; không có message broker, ORM, GPU hoặc worker inference thứ hai.
- <=512 quan sát/policy batch; ba category state, ba mẫu pending/category, <=12 mẫu bằng chứng/event, <=16 KiB snapshot/event. Danh sách API gọn; chi tiết được lấy riêng. Không lưu packet payload trong SQLite.
- <=1000 sự kiện đang lưu; tới quota thì trả lỗi/dừng phân tích thay vì bỏ cảnh báo âm thầm. State và event cùng transaction với observation, rollback không tiêu thụ bằng chứng.
- SQLite schema v3 nâng cấp v1/v2 bằng transaction, giữ manual reviews/report metadata/file cũ. Policy state không resume sau restart; evidence của phiên ngắt được invalidated.
- Giữ SQLite <=200 MiB gồm WAL/SHM; admission main DB an toàn như phase trước. Reports <=100 MiB và <=200 file, có pin download/cleanup file part; capture vẫn <=500 MiB.
- Một process/model; hai inference CPU threads. WS coalesce/throttle, số hàng phân trang/điểm chart và queue item/byte vẫn bị giới hạn. Inference/SQLite/export nằm ngoài API event loop.
- Không tự can thiệp adapter, chặn thiết bị, phát gói, disconnect hay thay đổi mạng.

## API bổ sung / mở rộng

| Endpoint | Chức năng |
|---|---|
| `GET /api/threat-policy` | Phiên bản, ngưỡng, giới hạn, ngữ nghĩa và khuyến nghị theo nhóm |
| `GET /api/alerts` | `q`, job/class/mode/origin/status/severity/evidence_status/from_time/to_time, limit/offset |
| `GET /api/alerts/{id}` | Snapshot đầy đủ có giới hạn, nguồn, khuyến nghị và tối đa 20 thao tác |
| `PATCH /api/alerts/{id}` | Lifecycle, note, severity; `use_policy_severity`; `reviewed_sample_count` gắn với trạng thái |
| `GET /api/history` | Giữ filter cũ, thêm `q`; link tới sự kiện của từng detection |
| `GET /api/reports/capabilities` | CSV/PDF thực có sẵn, nguyên nhân thiếu PDF và giới hạn bản tóm tắt |
| `POST /api/reports` | `job_id`, `scope` (`retained_detections`/`threat_events`), `format` (`csv`/`pdf`) |
| `GET /api/reports` | Thêm job/format/scope filter, giữ phân trang/download/delete có sẵn |

Query được kiểm tra và tham số hóa; `%`/`_` trong tìm kiếm là ký tự literal, không phải wildcard SQL. Không nhận đường dẫn máy chủ hoặc SQL từ client. CSV download giữ MIME cũ, PDF dùng `application/pdf` và extension đúng.

## Kiểm thử và bằng chứng

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase6-tests --junitxml=work/phase6_junit.xml
.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --frontend --streaming --threats
```

Baseline Phase 5: 214 passed / 2 skipped. Kết quả cuối, CPU/RSS/disk và các lần sửa lỗi nằm trong [PROGRESS.md](../PROGRESS.md). Evidence local: `work/phase6_junit.xml`, `phase6_resources.json`, `phase6_ui_checks.json`, `phase6_pdf_checks.json`, artifact hashes và final checks. Fixture nằm trong work/tests, được ghi CONTRACT; không phải traffic hay tấn công thật.

Kiểm chứng độc lập/paired AWID-PCAP và Live phần cứng vẫn chờ. Phase 6 không báo accuracy/F1 mới và không triển khai Phase 7 trở đi.

## Cơ sở khuyến nghị

Khuyến nghị là diễn giải của ứng dụng từ hướng dẫn WLAN chung, không phải xác nhận exploit hoặc bộ lệnh khắc phục tự động. Không đồng nhất nhãn AWID Injection với SQL injection. Tài liệu gốc:

- [NIST SP 800-153, WLAN configuration, monitoring and threshold-based observations (2012)](https://csrc.nist.gov/pubs/sp/800/153/final).
- [NSA, Securing Wireless Devices in Public Settings (2021)](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/2711968/nsa-issues-guidance-on-securing-wireless-devices-in-public-settings/).
- [ReportLab, Unicode/TrueType font embedding](https://docs.reportlab.com/reportlab/userguide/ch3_fonts/).
