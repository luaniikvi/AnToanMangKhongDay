# Đánh giá lại phần Offline — 12/12/2026

**Cập nhật sau góp ý ngôn ngữ:** đã triển khai lời cảnh báo dễ hiểu cho trường hợp chỉ đọc được một thông tin và phần giải thích AI trong desktop; xem [hướng dẫn desktop](DESKTOP_GUIDE.md). Đây là cải thiện diễn giải với thống kê quan sát thực, không thay đổi model hoặc các metric AWID bên dưới. 180 test liên quan đạt; kiểm tra native Offline và hash ghi ở PROGRESS.md.

**Đánh giá chủ quan: khoảng 8/10 cho đồ án/demo Offline.** Phần mềm có cấu trúc, luồng xử lý và bằng chứng vận hành khá tốt; chất lượng phát hiện từng lớp còn hạn chế. Bằng chứng mới đã rõ hơn, trong khi model và mã ứng dụng được giữ nguyên. Phần Live được hoãn theo yêu cầu, không dùng để chấm điểm phạm vi lần này và không bị loại khỏi roadmap.

## Bằng chứng được dùng

- Đánh giá AWID Test mirror đã thực thi: `work/awid-test-search/20261212-145359/evaluation.json` và `evaluation-execution.json`, 575.643 dòng, evaluator exit 0.
- Hồi quy phần mềm đã chạy trước đó: 319 passed, 2 skipped, 0 errors/failures trong 13 module, `work/server-temp/tool-review-20261212-105124/verification-summary.json`. Không chạy lại bộ test ở lượt tổng hợp này. Hai skip giữ nguyên ý nghĩa ban đầu; file mirror mới không tự biến chúng thành kiểm chứng độc lập.
- Probe chất lượng đầu vào đã tái hiện: `analysis-review.json` cùng thư mục review cũ; fixture dựng có ghi nhãn CONTRACT, không phải traffic/efficacy.
- Các PCAP công khai đã chạy và tài liệu/ảnh native UI đã lưu. Không mở thêm phiên UI, không chạy dữ liệu vào runtime chính ở lần đánh giá lại này.
- Kiểm tra mới: tính lại metric từ confusion matrix, so SHA-256 input và hai artifact với báo cáo; đều khớp. Bằng chứng `work/offline-reassessment-20261212-151126/evidence-check.json`. Không chạy lại 575.643 dòng hoặc đo mới CPU/RSS/disk vì mã, dữ liệu và artifact không đổi.

## Chất lượng AI đã đo trên bản AWID mirror

| Lớp thật | Số mẫu | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Normal | 530.785 | 98,98% | 99,21% | 99,09% |
| Flooding | 8.097 | 98,19% | **66,37%** | 79,20% |
| Impersonation | 20.079 | **82,86%** | 99,17% | 90,28% |
| Injection | 16.682 | 100,00% | **84,75%** | 91,75% |

Accuracy **98,3233%**, macro-F1 **90,0812%**. Normal chiếm phần lớn dữ liệu, nên cần đọc precision/recall từng lớp cùng accuracy. Toàn bộ 575.643 dòng có nhãn được đánh giá; 0 insufficient, 1.140 dự đoán low-confidence vẫn được tính theo hợp đồng evaluator.

- **Cảnh báo nhầm ở mức phân loại dòng:** 4.218/530.785 mẫu Normal bị xếp vào nhóm tấn công, **0,7947%**; trong đó 4.119 bị xếp Impersonation, 99 Flooding.
- **Bỏ sót tấn công:** 5.434/44.858 mẫu attack bị xếp Normal, **12,1138%**. Riêng Flooding: 2.723/8.097 (**33,63%**) bị bỏ sót; Injection: 2.544/16.682 (**15,25%**); Impersonation: 167/20.079 (**0,83%**).
- Các con số này là kết quả từng dòng. Benchmark hiện tại chưa đo precision/recall hoặc tỷ lệ cảnh báo của policy tổng hợp sự kiện trong ứng dụng.

Mức1 đã có kết quả tái lập trên benchmark. Chưa xác minh checksum gốc nhà phát hành hoặc overlap với Train của model; chưa có dữ liệu mạng độc lập. Kết quả làm tròn trùng metadata lịch sử là bằng chứng tái lập, không chứng minh khả năng tổng quát sang WPA2/WPA3. Rủi ro training pipeline cũ dùng lỗi chuyển đổi trên Test để chọn cột vẫn được ghi nhận; không sửa/train lại artifact hoặc định lượng ảnh hưởng từ lượt tái lập này.

## Đánh giá từng phần Offline

| Phần | Nhận xét theo bằng chứng hiện có |
|---|---|
| CSV / inference | Tốt trong phạm vi AWID đã hỗ trợ: chạy trọn Test, đúng thứ tự feature/class, xử lý từng chunk, kiểm tra giá trị và giữ nhãn thật ngoài đầu vào dự đoán |
| PCAP/PCAPNG | Có pipeline thật và guard link type/schema; hai PCAP công khai chạy hoàn tất, một file bị từ chối ở frame lỗi. Chưa có cặp PCAP/AWID cùng frame để chứng minh mapping thực nghiệm |
| Replay | Có kiểm thử phần mềm cho timestamp, tốc độ, Start/Stop và provenance. Không suy từ kiểm thử đó ra efficacy trên dữ liệu độc lập |
| Giao diện | Luồng chọn file → phân tích → đọc kết quả rõ hơn, tiếng Việt/cỡ chữ có điều chỉnh. Vẫn phải cuộn nhiều ở cửa sổ nhỏ; một số bộ lọc còn thuật ngữ kỹ thuật |
| History / reports / alerts | Có kiểm thử lưu trữ, phân trang, review, xuất báo cáo và giới hạn tài nguyên. Efficacy của alert aggregation chưa được đo trên independent traffic |
| Tài nguyên | Lượt AWID đã đo peak process-tree RSS khoảng182,93MiB; thời gian tổng khoảng6 phút35 giây. Số đo chỉ thuộc workload đó, không phải đảm bảo cho mọi file hoặc nhiều giờ vận hành |

## Vấn đề phần mềm cần ưu tiên

**Trường hợp chỉ có một thông tin đã được cảnh báo.** Review ban đầu tái hiện fixture chỉ có `feat_7=64`, 74 giá trị thiếu thật, được model xếp Normal với score0,999974 và giao diện dùng tone good. Sau góp ý, kết quả mới dùng heading **Thông tin đầu vào còn hạn chế**, tone warn và lưu ý kiểm tra file. Model vẫn đưa ra chính nhãn/score đó; không gọi fixture là một false negative trên traffic. Toàn bộ thiếu vẫn là insufficient.

Backend bổ sung thống kê số thông tin quan sát được cho toàn bộ file, tách khỏi giới hạn giữ chi tiết. Người dùng đọc diễn giải thông thường; số cột/thuật ngữ ở phần kỹ thuật. Điều kiện đánh giá chất lượng rộng hơn hoặc từ chối đưa ra nhận định vẫn cần xác minh theo loại frame/schema; nhiều trường AWID không tồn tại ở mọi frame. Không tự đặt yêu cầu đủ75, ngưỡng coverage hay điền số0. Đây chưa phải một bộ kiểm chứng chất lượng đầu vào hoàn chỉnh.

**Đưa kết quả kiểm chứng AI vào cách trình bày.** Màn hình model/báo cáo nên giúp người dùng thấy phạm vi AWID, nguồn dữ liệu, recall từng lớp, cảnh báo nhầm và bỏ sót; accuracy/score đơn lẻ không đủ. Đặc biệt cần thấy giới hạn Flooding. Đây là đề xuất, chưa thay đổi giao diện trong lượt review này.

**Bổ sung cặp tham chiếu cho PCAP và dữ liệu độc lập về sau.** Có CSV Test chưa chứng minh bộ trích xuất PCAP đúng ở mọi frame. Dữ liệu tham chiếu và bộ kiểm chứng độc lập cần provenance/nhãn; giữ final Test khỏi quá trình chọn ngưỡng. Không hứa tăng recall chỉ bằng đổi giao diện hoặc ngưỡng khi chưa đo riêng.

## Bảo toàn và phạm vi

Không sửa mã ứng dụng, model, threshold hoặc policy; không download/cài thêm, chẩn đoán adapter hoặc thu traffic. Báo cáo mới nằm trên D:. Hai artifact vẫn khớp baseline:

- Model: `96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9`.
- Features: `44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88`.

Lời cảnh báo và giải thích người dùng đã được cập nhật sau review; đề xuất dashboard metric từng lớp và các data gate vẫn còn. Tool phù hợp demo/phân tích AWID Offline có giải thích giới hạn; chưa đủ bằng chứng để khẳng định phát hiện tốt mọi loại tấn công hay mọi mạng Wi-Fi.
