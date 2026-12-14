# Giới hạn và gate nghiệm thu

Xem [trạng thái hiện tại](FINAL_STATUS.md) và [bản kiểm tra ngày 05/12/2026](../FINAL_AUDIT.md).

## AI và dữ liệu

### Bổ sung ngày 13/12/2026

- XAI giải thích dự đoán theo lớp của từng dòng còn trong bộ nhớ. Top N chỉ là phần hiển thị. Đóng góp và nền tính trên thang điểm thô. Dữ liệu bị thiếu, tương quan giữa các trường và lệch miền có thể ảnh hưởng giải thích. Không suy diễn nguyên nhân hoặc danh tính.
- Lịch sử có thể tồn tại lâu hơn cache. Tối đa 20.000 dòng hoặc 24 MiB dữ liệu cache cho các phiên cộng lại. Chi tiết khung và biểu đồ chỉ phản ánh phần còn quan sát được. Chạy lại file nếu cache hết hạn. Bộ lọc mẫu sai chỉ đọc các dòng còn lưu của SQLite, còn ma trận toàn file tính trong khi đọc.
- Địa chỉ và SSID có thể nhạy cảm. Chỉ mở bản ghi được phép. CSV có trường quan sát nhưng không có payload hay số frame gốc đáng tin cậy. Địa chỉ đơn hướng có thể là bên liên lạc ngoài WLAN. Một AP có thể hiện nhiều dòng nếu cấu hình công bố thay đổi.
- Chẩn đoán lại Wi-Fi 2 ngày 13/12 cho thấy AX201 ở managed, kênh 52, WlanHelper không báo monitor và Dumpcap không liệt kê kiểu WLAN ở chế độ hiện tại. Không thu vật lý trong đợt này. Các thử nghiệm USB trước đây là lịch sử riêng.

- Theo yêu cầu tìm/lưu file Test ngày12/12/2026, đã có mirror Kaggle AWID-CLS-R Test:575.643 dòng/155 cột/cả bốn nhãn, lưu cùng nguồn/hash ở work/awid-test-search (cục bộ, `work/awid-test-search/README.md`). Byte identity với nhà phát hành và overlap Train chưa xác minh; không coi đây là independent traffic. Ba PCAP công khai Wireshark vẫn chỉ kiểm tra tương thích Offline: WPA2 hoàn tất16 frame, Nokia hoàn tất1.180 frame, WPA-Induction bị từ chối tại frame21; không có ground truth efficacy cho các PCAP đó. Nguồn/hash ở work/offline-samples (cục bộ, `work/offline-samples/README.md`). Accuracy98.3233%/macroF1 90.0812% trong training_meta vẫn là metadata cũ, không phải độ chính xác mạng hiện tại; kết quả chạy mirror phải đọc riêng trong báo cáo đánh giá.
- Đánh giá lại toàn bộ mirror trên model cố định đã hoàn tất: accuracy98,3233%, macro-F1 90,0812%, row-level false alarm0,7947%, miss12,1138%. Recall Flooding chỉ66,37% (2.723/8.097 mẫu bị dự đoán Normal), Injection84,75%; không dùng accuracy toàn cục thay cho hiệu quả từng lớp. Metric gồm1.140 dự đoán điểm thấp; đây không phải metric alert aggregation/physical Live hoặc kiểm chứng độc lập, không giải quyết tự động giới hạn phương pháp training cũ.
- Chưa có independent input có nhãn và provenance/overlap đã xác minh; không dùng train tự tuyên bố holdout hoặc xem PCAP công khai không nhãn là bằng chứng efficacy. Fixture/mock chỉ kiểm tra hợp đồng phần mềm, không phải traffic, attack evidence hoặc efficacy benchmark.
- Model AWID2/CLS-R dùng75 feature/bốn nhóm tổng quát. Không tự tương thích AWID3/CIC/WSN, flow Ethernet/IP hoặc mọi WPA2/WPA3/nhà riêng. Score chưa hiệu chỉnh, không phải xác suất compromise.
- Mapping có publisher/dissector/type/conversion contracts và TShark thật trên fixture bytes; **chưa có cặp PCAP/AWID thật cùng-frame**. Thiếu thật giữ NaN; lỗi column/type/ambiguity/truncation bị chặn. Coverage/quality vẫn cần đọc cùng score.
- Policy heuristic chưa đánh giá/hiệu chỉnh trên independent traffic, không khẳng định kỹ thuật attack chi tiết hơn class. Đây là IDS, không IPS.
- Audit source pipeline training cũ thấy `file_manager.py` có loại cột dựa vào lỗi chuyển đổi ở Test (`test_bad_cols`), rồi thay đổi valid_cols/X_train. Đây là rủi ro phương pháp đánh giá gốc cần xem xét, không phải mức leakage/accuracy loss đã đo; thiếu dataset để định lượng. Không sửa/train lại artifact trong audit.

## Live hiện tại

**USB cập nhật 07/12/2026:** lỗi Code28 ban đầu đã được xử lý sau khi người dùng cho phép cài driver riêng cho UB91/AR9271 (`USB\VID_0CF3&PID_9271`). Windows Update cài driver2.0.0.32/oem79.inf, signer Microsoft Windows Hardware Compatibility Publisher, không yêu cầu reboot. USB tên **Wi-Fi**, WlanHelper báo **master, managed, monitor**. Người dùng đã Start một phiên thật nhưng **0 frame/0 mẫu, capture_verified=false**. Khi dừng, đổi về managed bị Access denied; helper có quyền admin sau đó báo Success nhưng đọc lại vẫn monitor. Chỉ sau khi khởi động lại riêng USB bằng PnPUtil mới xác nhận managed. Intel **Wi-Fi2** vẫn Up. Mạng đích của phiên trùng kết nối Intel ở kênh161, USB ở kênh1; giá trị2412MHz đã nhập không tự đổi kênh. Cần chọn đúng mạng/băng tần/kênh trước test tiếp. Code mới giữ lỗi thu trước khi lỗi khôi phục ghi đè; backend đang chạy cần khởi động lại để áp dụng và xóa trạng thái cleanup-failed. Xem [PROGRESS](../PROGRESS.md).

Raw802.11 đã bật, Npcap1.90 chạy; AX201/driver23.120.0.3 vẫn managed, EN10MB-DOCSIS. Blocker managed-only của Intel không áp dụng cho USB mới. Physical Live **đã thử nhưng chưa thu được frame**, chưa PASS; nguyên nhân0 frame chưa được xác minh, không quy hết cho một nguyên nhân. Radio/driver latency, physical drops/USB removal và tự khôi phục sau Stop còn chưa nghiệm thu. Audit05/12 không đổi driver; cài USB07/12 và khôi phục sau Start là các bước được cho phép riêng, không thay Registry/bảo mật hoặc tạo tấn công. [Live guide](LIVE_MONITORING_GUIDE.md)

Queue drops có counter; kernel drops hiện null/chưa đo. Frequency trên form chỉ đối chiếu, không auto-hop/set kênh. Mode cũ không rõ hoặc restore thất bại cần thủ công. USB hỗ trợ Linux monitor mode chưa chứng minh Windows/Npcap; không yêu cầu cài OS/VM khác.

## Những mục checklist chưa triển khai

| Mục | Hiện trạng |
|---|---|
| CSV Replay | CSV Offline chunked; Replay chỉ PCAP/PCAPNG timestamp. Không bịa nhịp CSV |
| Pause/Resume Replay | Có Start/Stop/speed; chưa có Pause/Resume |
| Sliding time window | Policy dùng **cửa sổ cố định**10 giây nguồn/100 dòng CSV |
| Cooldown/threshold policy chỉnh UI | Có dedup/episode gap30 giây/300 dòng; không có cấu hình riêng. Score0.8/coverage0.2/min3 và severity là policy có version |
| Report theo khoảng thời gian bất kỳ | Report theo **một phiên hoàn tất**. History/alerts có filter thời gian riêng |
| Storage/capture caps chỉnh Settings | Limits chỉ đọc; BSSID/duration/frequency ở Live form; không chỉnh driver/caps tại Settings |
| Mọi browser/nút/tổ hợp timing | Chỉ có API tests/browser matrix nêu rõ. Upload-abort trên loopback quá nhanh; delete execution test API fixture, browser chỉ confirm/Keep |

Ghi **NOT TESTED — chưa triển khai** cho các mục đó, không báo PASS hoặc dựng nút giả. Nếu rubric bắt buộc, cần thống nhất mở rộng trước khi coi rubric đạt đầy đủ.

## Vận hành và tài nguyên

- Dưới1GiB/3GiB là số đo có workload/scope, không bảo đảm mọi file/traffic. Probe ngắn không chứng minh không memory leak nhiều giờ. Browser RSS/base Python/driver/font không thuộc totals nếu chưa đo riêng.
- Bounded pipeline/admission/queues; DB200MiB incl WAL/SHM, capture500MiB, report100MiB. Quota có thể từ chối. Detail20.000/phiên, summary toàn input; PDF30 events/40 pages.
- Một worker/hai inference threads, loopback; không auth/TLS/multi-user/LAN hardening. Không public trực tiếp. Pickle chỉ từ project đáng tin cậy, không nhận model lạ.
- Windows batch/PTY có thể exit1 và hỏi kết thúc batch sau Ctrl+C dù Uvicorn đã cleanup. Dừng stream trước; không tự coi mọi exit1 là lỗi cleanup hoặc khẳng định zero-exit launcher.
- Bản giải nén không.git; không commit/push. Giữ dependency training/base của người dùng. API compatibility/CLI không được UI gọi trực tiếp vẫn có mục đích, không xóa dựa vào call-site đơn thuần.

Thêm provenance/nhãn/holdout và same-frame comparison theo [INDEPENDENT_VALIDATION](INDEPENDENT_VALIDATION.md). Báo cả failed/blocked và coverage, không lấp thiếu evidence bằng accuracy training.
