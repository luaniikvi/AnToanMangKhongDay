# Kịch bản demo bảo vệ

Chỉ dùng input thật được phép cho demo traffic thật. Không tạo dữ liệu/cảnh báo giả để làm đẹp dashboard. Fixture CONTRACT trong tests/work là bằng chứng phần mềm riêng. Model không cần dataset để mở app; nhưng hiện thiếu AWID Test/CSV/PCAP thật phù hợp, nên bước phân tích/detection thực **BLOCKED BY TEST DATA**. [Audit](../FINAL_AUDIT.md)

## A — Máy hiện tại, chưa có USB monitor-mode

1. Mở start.bat, giữ cửa sổ server, truy cập http://127.0.0.1:8000/. Không training/download/capture tự động. Cổng bận dùng --port8001, không tắt tiến trình lạ.
2. Dashboard: chỉ số/history thật đang có, các nhãn nguồn. Trống giữ trống; rate chưa có để unavailable. REST chính, WS hint cập nhật.
3. Giới thiệu luồng input → kiểm tra → AWID75/preprocess → LightGBM → policy → SQLite/WS/UI; một worker/hai inference threads/local assets.
4. Model Insights: status/checksum/75 feature/250 vòng/1000 cây/class map. Accuracy98.3233%/macroF1 90.0812% và confusion matrix/importance là metadata/ảnh training cũ, không phải số đo live. Tìm feat_153 để chỉ data.len mapping.
5. Live: chọn Intel/mở diagnostic. Raw bật/Npcap1.90 sẵn nhưng driver hiện managed-only. Không ép Start, đổi Registry hoặc dùng Ethernet thay Wi-Fi.
6. Khi có **CSV thật**: chọn AWID154/155 hoặc schema75 đúng, Phân tích, xem progress/quality/score/coverage. File>32MiB dùng CLI chunked. Chưa có thì ghi thiếu dữ liệu, không thay train rồi gọi độc lập.
7. Khi có **PCAP/PCAPNG802.11 thật**: upload, kiểm tra tương thích/extraction/quality; Ethernet bị từ chối là đúng. Chưa có capture phù hợp thì ghi blocked.
8. Với capture có timestamp: Lưu nguồn Replay, chọn speed/Start; chỉ rõ REPLAY và latency ứng dụng. Stop hủy evidence tạm; để phiên khác hoàn tất nếu cần report. CSV Replay/Pause/Resume chưa có.
9. Alerts: nếu có event đủ điều kiện, mở count/score/coverage/window/provenance/guidance rồi review. Không có event thì giải thích ngưỡng, không seed giả. Severity có bằng chứng/override audit.
10. History: tìm/lọc thời gian/nguồn/nhóm/phân trang. Reports chọn **phiên hoàn tất**, CSV detail/event hoặc PDF summary, tải xuống. Không có global date-range report; PDF có cap.
11. Settings: low-confidence threshold, batch, theme/page size; Save/Discard/Reload. Limits chỉ đọc, policy threshold không có điều khiển riêng. Khôi phục cấu hình mong muốn.
12. Stop stream/chờ inactive rồi Ctrl+C. Windows có thể hỏi kết thúc batch; giữ evidence/report, không xóa dữ liệu đang hoạt động.

Khi data gate mở chưa được, trình bày tests có sẵn và lỗi audit đã sửa như bằng chứng phần mềm; không gọi inference trên fixture là traffic/attack thật.

## B — Sau khi có USB Windows/Npcap phù hợp

Đọc đầy đủ [LIVE_MONITORING_GUIDE](LIVE_MONITORING_GUIDE.md):

1. Cắm USB, kiểm tra driver riêng, giữ Intel cho Internet.
2. Live → Refresh → chọn USB đúng, lưu diagnostic JSON.
3. Kiểm tra tools/Npcap/raw/modes/current link type; chưa thấy frame thì chưa PASS.
4. Chọn lab/BSSID/kênh được phép/thời lượng ngắn, đọc xác nhận rồi Start rõ ràng.
5. Quan sát verifying802.11 → running/frame thật, feature quality, inference/charts. Không bảo đảm model sẽ đúng trên mạng đích; alert chỉ khi output đủ policy.
6. Stop, kiểm tra child/readers/temp/mode USB và Intel bình thường. Chỉ thử rút USB khi có phép trong lab, ghi lỗi/cleanup.
7. History/report/provenance, chỉ lưu source khi chủ động chọn. Đánh giá paired AWID/reference/ground truth riêng trước kết luận accuracy/recall/F1.

Nếu driver/quyền/kênh/data không đáp ứng, giữ evidence và status đúng; không tự thao tác hệ thống vượt phạm vi. Mua USB không tự chứng minh efficacy.

## Dàn ý báo cáo

1. Bài toán/phạm vi/quyền thu, AWID2/WEP và bốn class.
2. Dataset/model gốc, conversion/order/mapping75; training cũ khác triển khai app.
3. Kiến trúc/modes/provenance, CPU/queue/chunk/quota/API/WS/SQLite/UI.
4. Policy cửa sổ cố định/dedup/gap/severity/lifecycle/review, không IPS.
5. Tests executed và hardware diagnostics riêng; status theo FINAL_AUDIT; không lấy training accuracy làm accuracy mạng hiện tại.
6. Benchmark với input/time/sampling/boundary/RSS/CPU/disk và giới hạn, không efficacy từ fixture.
7. Hạn chế hardware/data/paired parity/chức năng thiếu, kế hoạch nghiệm thu USB/independent input.

Xem [USER_GUIDE](USER_GUIDE.md), [LIMITATIONS](LIMITATIONS.md), [INDEPENDENT_VALIDATION](INDEPENDENT_VALIDATION.md). Đây là kịch bản chính thay bản demo cũ để tránh mâu thuẫn.
