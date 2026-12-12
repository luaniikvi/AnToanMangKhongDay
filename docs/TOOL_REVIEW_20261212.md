# Đánh giá WiFi Sentinel AI — 12/12/2026

**Bản đánh giá ban đầu, trước khi lấy được AWID Test mirror.** Xem [đánh giá Offline cập nhật](OFFLINE_REVIEW_20261212.md) sau kết quả 575.643 dòng; người dùng đã yêu cầu để Live sang bước sau. Các nhận xét và tình trạng thiếu dữ liệu dưới đây giữ theo thời điểm review ban đầu.

Tool có nền tảng phần mềm khá chắc và phù hợp demo đồ án, phân tích Offline trong phạm vi schema đã hỗ trợ. Chưa đủ bằng chứng để nghiệm thu như IDS bảo vệ mạng Wi-Fi thực tế. Đánh giá chủ quan cho bản đồ án hiện tại: **7,5/10**; đây không phải điểm đo độ chính xác AI hay chứng nhận an toàn.

## Phạm vi và bằng chứng

Đọc mã backend/desktop/inference/extractor/policy, tài liệu và ảnh giao diện đã có; chạy hồi quy toàn bộ 13 file `tests/test_*.py` trong ba nhóm process tách biệt, kiểm tra dependency, chẩn đoán capture chỉ đọc và chạy lại ba PCAP công khai sẵn có. Kiểm tra thêm đầu vào thưa bằng fixture dựng có ghi nhãn CONTRACT, qua FileAnalyzer/model thật và hàm trình bày desktop. Không coi fixture là traffic hay bằng chứng tấn công.

Bằng chứng local nằm trong `work/server-temp/tool-review-20261212-105124/`: `verification-summary.json`, ba file XML/log/exit theo nhóm bên dưới, `hardware.json`, `analysis-review.json`, hai CSV CONTRACT. Đây là file kiểm chứng local, không bảo đảm có trong bản clone khác.

Kết quả cuối: **319 passed, 2 skipped, 0 failures, 0 errors**; warnings-as-errors (`-W error`), không dùng pytest cache, basetemp/runtime nằm trên D:. Các nhóm đều exit 0. Lượt single-process ban đầu bị gián đoạn do dịch vụ chạy công cụ khởi động lại, không có JUnit tổng kết và không được tính là một lượt PASS.

| Nhóm / tên bằng chứng XML | Passed | Skipped | Thời gian pytest |
|---|---:|---:|---:|
| `desktop-inference.xml` | 67 | 1 | 74,117 giây |
| `analysis-api.xml` | 161 | 1 | 137,558 giây |
| `streaming-finalization.xml` | 91 | 0 | 268,897 giây |

Hai skip là gate CSV thực do người dùng cung cấp và PCAP độc lập chưa có đầu vào; không được báo là đã kiểm chứng dữ liệu độc lập. Nhóm test chạy song song trong các process cách ly, nên không cộng các thời gian trên thành thời gian thực của lượt review. Đây cũng không phải benchmark latency/throughput ứng dụng.

`pip check`: **No broken requirements found**. Hai pickle giữ nguyên SHA-256 trước/sau các probe; kiểm tra cuối lượt được ghi trong PROGRESS.md.

| Input công khai đã có | Chạy lại trong lượt đánh giá | Giới hạn kết luận |
|---|---|---|
| WPA2 link-up | Hoàn tất 16 frame, model dự đoán 16 Normal; 25–54/75 đặc trưng quan sát được | Không có nhãn đối chứng; không phải kiểm chứng efficacy WPA2 |
| Nokia join | Hoàn tất 1.180 frame, model dự đoán 1.179 Normal/1 Flooding; 11–32/75 đặc trưng | Không xác nhận frame Flooding là tấn công hay false positive |
| WPA-Induction | Thất bại `not_80211` tại frame 21, không xuất kết quả hoàn tất | Là bằng chứng đường từ chối input, không báo phân tích thành công |

Không phân tích file tự động trong runtime chính, không tạo lịch sử/cảnh báo giả trong ứng dụng của người dùng. Không capture, thay mode/kênh/mạng/driver/Registry, train, sửa artifact, cài dependency, tải dữ liệu hoặc truy cập GitHub.

## Điểm làm tốt

- Backend, inference, capture và storage có phân tách; desktop dùng lại dịch vụ local. Một model dùng chung, có khóa load/predict, kiểm tra thứ tự 75 đặc trưng và class IDs; giới hạn hai luồng inference.
- CSV theo chunk, kiểm tra giá trị numeric/hex/schema; PCAP kiểm tra container, link type, phiên bản/type TShark. Giá trị thật sự thiếu giữ NaN; mẫu hoàn toàn trống trả `insufficient_data`.
- Offline, Replay và Live có provenance riêng; kết quả tạm/phiên lỗi không tự thành bằng chứng hợp lệ. Alerts có tổng hợp/dedup, review và lịch sử; báo cáo gắn với phiên.
- Có giới hạn upload/job/queue theo item và byte, retention/quota và xử lý cleanup. Loopback, kiểm tra Host/Origin, CSP, đường dẫn và subprocess dùng argument list phù hợp công cụ local.
- Giao diện tiếng Việt đọc được, có chỉnh cỡ chữ, bước tiếp theo và phân biệt kết quả thiếu dữ liệu/điểm thấp. Ảnh đã lưu cho thấy trạng thái lỗi và kết quả được diễn giải rõ hơn JSON thuần.

## Vấn đề và ưu tiên

### Cao — độ đầy đủ đầu vào chưa chi phối cách diễn giải kết quả

`backend/app/config.py:17` đặt `minimum_present_features=1`; `core/inference.py:186` chỉ so số đặc trưng quan sát được với ngưỡng này. `low_confidence` chỉ dựa vào score. `desktop/presentation.py` chưa cảnh báo riêng về feature coverage thấp; bảng phân tích desktop cũng chưa có cột coverage.

Tái hiện bằng CSV 75 cột đúng schema: chỉ `feat_7=64`, 74 cột còn lại thiếu thật (`?`). FileAnalyzer hoàn tất, model thật dự đoán Normal với score **0,9999741543**, status `predicted`, coverage **1/75 = 1,33%**. Phần tóm tắt dùng heading “Chưa ghi nhận dự đoán bất thường”, tone `good`, chỉ có lưu ý chung. Probe toàn bộ 75 cột thiếu được từ chối dự đoán đúng cách.

Đây là điểm yếu trong đánh giá chất lượng đầu vào và UX, không chứng minh false negative trên traffic thật. Không nên chỉ nâng ngưỡng tùy ý hoặc bắt mọi frame có đủ 75 đặc trưng: nhiều trường AWID chỉ tồn tại ở một số loại frame. Nên hiển thị coverage rõ, tách chất lượng dữ liệu khỏi score, và xác minh điều kiện từ chối đưa ra nhận định theo loại frame/dữ liệu tham chiếu.

### Blocker dữ liệu — chưa chứng minh chất lượng phát hiện ngoài benchmark cũ

Chưa có bộ độc lập có nhãn/provenance/overlap đã xác minh; chưa có cặp PCAP/AWID thật của cùng từng frame để đối chiếu extractor. Metadata accuracy **98,3233%**, macro-F1 **90,0812%** là kết quả lịch sử, không phải kết quả lượt đánh giá này hoặc mạng hiện tại. Score chưa được hiệu chỉnh. Model AWID2 từ testbed WEP chưa có bằng chứng efficacy trên mạng WPA2/WPA3 đích.

Mã training cũ ở `file_manager.py:405–424` dùng lỗi chuyển đổi trên Test để loại cột khỏi cả Train. Đây là preprocessing chịu ảnh hưởng Test và rủi ro phương pháp đánh giá cần ghi nhận; chưa định lượng ảnh hưởng, không kết luận metric cũ sai bao nhiêu. Giữ nguyên artifact theo quy định dự án.

Ưu tiên tiếp theo là same-frame mapping parity, rồi đánh giá tập có nhãn độc lập với precision/recall/F1 từng lớp, false alarms, miss rate và coverage. Không lấy số pytest hay hai PCAP không nhãn thay cho các phép đo này.

### Blocker phần cứng/nghiệm thu — Live chưa được xác nhận

Chẩn đoán mới thấy 9 interface; `Wi-Fi 2` đang managed, channel 52, link types hiện tại EN10MB/DOCSIS. Npcap chạy và raw802.11 bật, nhưng WlanHelper báo `monitor_unsupported`. Không có USB Wi-Fi trong inventory Dumpcap hiện tại. Đây là khả năng adapter/driver tại thời điểm kiểm tra, không kết luận phần cứng vĩnh viễn không hỗ trợ mọi OS.

Không Start/capture trong lượt này. Kiểm thử pipeline bằng process/driver double không chứng minh Live vật lý. Cần phiên được cho phép riêng để xác nhận raw 802.11 thật, BSSID/kênh, Start/Stop, drops, độ trễ, rút/cắm adapter và khôi phục mode. Lịch sử có phiên thật 0 frame; chưa thể báo Live PASS.

### Vừa/thấp — UX, bảo trì và tài liệu

- Chữ lớn dễ đọc nhưng ở cửa sổ nhỏ phải cuộn nhiều; còn các giá trị kỹ thuật tiếng Anh ở một số bộ lọc. Nên giữ bước chính và kết luận ngắn, đưa chẩn đoán sâu vào phần tùy chọn.
- `desktop/app.py` chứa tám trang và nhiều điều phối trong một file lớn. Tách từng view khi tiếp tục phát triển sẽ giúp sửa/test dễ hơn; chưa cần đổi stack.
- `docs/INSTALL_WINDOWS.md` và `docs/LIMITATIONS.md` còn câu “không có .git” trái với root hiện có. Một số tài liệu cũ mô tả launcher web trong khi mặc định đã là desktop; snapshot lịch sử cần được dẫn rõ để tránh dùng nhầm trạng thái. Không sửa các tài liệu đó trong lượt review này.
- Thiết kế hiện tại phù hợp single-user local. Auth/TLS/LAN/multi-user và kiểm thử vận hành dài hạn chưa có bằng chứng nghiệm thu; không xem các guard local là chứng nhận triển khai công khai.

## Tài nguyên và giới hạn review

Không đo mới CPU/RSS/disk compliance hay physical-Live latency trong lượt này. Số đo UI trước đó khoảng 310,16 MiB peak RSS và 583,65 MiB storage theo scope ghi ở PROGRESS.md là bằng chứng lịch sử của probe ngắn, không phải số đo lại hoặc kiểm thử nhiều giờ. Lượt regression cũng không phải benchmark production.

Ưu tiên triển khai đề xuất: **(1)** cảnh báo/chặn diễn giải quá mức khi chất lượng đầu vào thấp, **(2)** dữ liệu đối chứng cho mapping và efficacy, **(3)** nghiệm thu Live vật lý, **(4)** đồng bộ tài liệu và thu gọn UX. Các đề xuất chưa được triển khai trong yêu cầu đánh giá này.
