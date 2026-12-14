# Kịch bản demo bảo vệ

## Chọn file theo tình huống

Trên máy đã chuẩn bị, mở [DEMO](../DEMO/) cạnh `start.bat`. Xem [hướng dẫn một trang](../DEMO/00%20-%20Đọc%20trước%20khi%20demo.pdf). Trong **Phân tích file → Chọn file từ máy**, chọn một CSV ở **01 - Demo chính**. Giữ CSV AWID 2 và bấm **Bắt đầu phân tích**. Nếu chỉ có một phút, chọn **06 - Tổng hợp 4 nhóm.csv**.

Các file 01–06 trong thư mục chính **có nhãn gốc** để xem đúng sai ngay. Muốn giấu đáp án trước khi trình bày, dùng A01–A06 tương ứng trong **02 - Mở rộng → A - AI tự đoán**. Mục B có hai bản 1.000 dòng, mục C có hai bản ghi Wi-Fi, mục D chỉ dùng để minh họa ứng dụng từ chối file lỗi. Các đường dẫn trong `work` ở phần sau là vị trí dữ liệu gốc.

[Bản ZIP](../work/exports/WiFi-Sentinel-DEMO.zip) chứa dữ liệu và hướng dẫn. Giải nén trước khi chọn file. Bộ này dùng với ứng dụng đã cài trên máy.

## Thử nhanh trước khi trình bày

[Xem ảnh minh họa từng nút](HUONG_DAN_NHANH.png)

Mở **Tổng quan → Thử với file mẫu → Bắt đầu phân tích**. Đọc số dòng AI đoán đúng và số dòng bỏ sót trong file. Bấm **Xem dòng bị bỏ sót**, nhấp đúp một dòng và mở **Đọc nhanh**. Đây là các dòng AWID đã chọn để minh họa. Lần thử lưu vào lịch sử và không bật thu Wi-Fi.

## Lộ trình 7 phút với phần giải thích

1. Nêu mục tiêu WIDS hỗ trợ người vận hành tìm và kiểm tra dấu hiệu bất thường. Không tự can thiệp thiết bị.
2. Mở biểu tượng WiFi Sentinel AI, giới thiệu luồng [Qt → FastAPI → LightGBM → SQLite](PROJECT_ARCHITECTURE.md). Chờ AI sẵn sàng.
3. Vào **Phân tích file**, chọn `work/demo-offline/01-Nap-file/06.csv`, giữ AWID 2 và bấm **Bắt đầu phân tích**.
4. Chỉ ra 154 trường nguồn và 75 đầu vào theo mô hình. File này không có nhãn gốc nên **Sai số AI** được ẩn.
5. Xem bốn nhóm ở **Chi tiết kết quả**, lần lượt chọn nhãn AI và **Lọc mẫu**. Điểm dùng xếp lớp, không phải xác suất bị xâm nhập.
6. Nhấp đúp một dòng. Đọc **Đọc nhanh** rồi vào **Giải thích AI** để chọn Top 5, 10, 20 và lớp đang xem. Đọc nền, tổng cả 75 đóng góp và điểm thô. Trường đang thiếu vẫn có thể mang đóng góp.
7. Nếu có `work/offline-samples/Network_Join_Nokia_Mobile.pcap` và TShark tương thích, nạp bản ghi, mở **Xem gói tin và điểm phát Wi-Fi**. Lọc Management, xem Beacon và BSSID trong khung gốc. Nhấp đúp một khung để đối chiếu trường quan sát được với dự đoán AI.
8. Nạp `work/demo-offline/02-Doi-chieu/06-nhan-goc.csv`. Xem **Sai số AI**. Đọc ma trận theo hàng thật, cột dự đoán. Nhãn thứ 155 chỉ dùng đối chiếu.
9. Lọc **Flooding → Normal**, mở một mẫu, so đóng góp của hai lớp. Dùng thêm `02-Doi-chieu/05-nhan-goc.csv` để thấy 20 mẫu bỏ sót đã chọn. Mẫu minh họa không đại diện tỷ lệ chung.
10. Mở **Cảnh báo**, đối chiếu mã phiên và dòng bằng chứng với kết quả AI. Giải thích điều kiện gom cụm. Trạng thái đã xử lý chưa xác nhận tấn công.
11. Vào **Mô hình AI** xem kết quả trên AWID Test. So sánh Recall của Flooding với các nhóm còn lại. Dùng [báo cáo thử nghiệm](TEST_REPORT.md) để phân biệt kết quả toàn tập với ví dụ đã chọn.
12. Kết thúc bằng giới hạn lệch miền WEP, thiếu đối chứng train và dữ liệu thực, chẩn đoán Live chưa đạt. Không bấm Start khi chưa được phép. Hướng kế tiếp là kiểm tra cặp khung/CSV cùng nguồn và đánh giá mạng độc lập.

Nếu đã đóng ứng dụng hoặc cache hết chỗ, chạy lại đúng file để mở XAI. Không dùng kết quả cũ của phiên khác.

## A — Demo Offline từng trường hợp

Mở [PDF 10 trang có ảnh và lời thoại](../work/demo-offline/DEMO-OFFLINE.pdf) trên máy đã chuẩn bị dữ liệu. Bấm từng hàng ở trang đầu để xem tình huống tương ứng. Mở `start.bat` → **Phân tích file → Chọn file từ máy**. Trong `work/demo-offline/01-Nap-file`, chọn từng file theo bảng, giữ **AWID 2 · 154/155 cột** và bấm **Bắt đầu phân tích** mỗi lần. Chờ **HOÀN TẤT** đúng tên file ở bên phải.

> Thưa thầy, em dùng dữ liệu Wi-Fi đã ghi trong tập Test AWID2 của Đại học Aegean, qua bản sao trên Kaggle. Em tách nhãn gốc ra để đối chiếu sau khi AI dự đoán. Các ví dụ được chọn để cho thấy cả trường hợp nhận đúng và bỏ sót.

| File | Nhãn gốc | Chỉ vào kết quả |
|---|---|---|
| 01.csv | 20 bình thường | 0 cần xem xét |
| 02.csv | 20 Flooding | 20 Flooding, 11 có điểm thấp ở cấu hình đã thử |
| 03.csv | 20 giả mạo | 20 Giả mạo |
| 04.csv | 20 chèn gói | 20 Chèn gói |
| 05.csv | 20 Flooding khác | 20 Bình thường. Mở [bảng đối chiếu](../work/demo-offline/BANG-DOI-CHIEU.csv) và lọc 05.csv để minh họa bỏ sót |
| 06.csv | Gộp 100 dòng của 5 file trên theo thứ tự gốc | 40 Bình thường và 60 cần xem xét, gồm 20 mỗi nhóm bất thường |

Vào **Báo cáo**, chọn phiên 06.csv vừa chạy → **Tóm tắt kết quả → CSV → Tạo báo cáo → Lưu file về máy**. Báo cáo thử nghiệm ghi 3 cảnh báo tổng hợp. Trang Cảnh báo có thể chứa các phiên khác. Không cộng các phiên, không suy ra số vụ tấn công từ số dòng hay số cảnh báo.

File 01, 03, 04, 05 dùng 20 dòng đầu mỗi nhóm. File 02 dùng mẫu thứ 4.039–4.058 trong nhóm Flooding. Các ví dụ được chọn sau khi xem dự đoán, không dùng để ước lượng độ chính xác. Thư mục `02-Doi-chieu` giữ dòng gốc có nhãn. Xem `work/demo-offline/nguon.json` để tra số dòng và mã băm. Dữ liệu và tài liệu trong `work` chỉ có trên máy đã chuẩn bị.

## A.1 — Phương án khác với một file 1.000 dòng

Mở `start.bat` tại thư mục gốc. Chuẩn bị sẵn thư mục `D:\AnToanMangKhongDay-main\work\awid-test-search\files`. Các file chỉ có trên máy đã chuẩn bị dữ liệu, không đi kèm mọi bản sao mã nguồn. Demo này không cần thu gói hoặc bật Live.

### 1. Giới thiệu nguồn trước khi chọn file

> Thưa thầy, chức năng Offline dùng để xem lại dữ liệu Wi-Fi đã ghi trước đó. Ví dụ hôm nay em dùng AWID2 của Đại học Aegean, Hy Lạp. Em lấy phần Test của bộ AWID-CLS-R qua bản sao do zhiqingcui đăng trên Kaggle. Dữ liệu này được thu trong môi trường nghiên cứu dùng WEP. Em không thu các gói này tại phòng học.

Mở [trang AWID2 của trường](https://icsdweb.aegean.gr/awid/awid2) để giới thiệu bộ dữ liệu và [bản sao Kaggle](https://www.kaggle.com/datasets/zhiqingcui/awidclsr) để chỉ nơi lấy file, phiên bản 1. Nếu không có Internet, mở `work/awid-test-search/README.md` và `20261212-145359/demo-subset.json` trong cùng thư mục. Tài liệu ghi mã SHA-256 và số dòng gốc. Chưa có mã băm từ trường để xác minh bản sao khớp từng byte với bản do trường phát hành.

### 2. Chạy trước với file đã bỏ nhãn

**Phân tích file → Chọn file từ máy → `AWID-CLS-R-Tst-demo-1000-154cols.csv` → AWID 2 · 154/155 cột → Bắt đầu phân tích.**

> Tập kiểm thử có 575.643 dòng. Để trình bày ngắn gọn và có đủ bốn nhóm, em lấy 250 dòng đầu mỗi nhóm, giữ thứ tự gốc rồi bỏ cột đáp án. Mỗi dòng mô tả một khung Wi-Fi. Công cụ kiểm tra định dạng, chọn 75 đặc trưng theo mô hình đã lưu và dùng LightGBM để phân loại từng dòng.

File đầy đủ khoảng 268 MiB, vượt giới hạn CSV 32 MiB của giao diện. Dự án đã đánh giá riêng bằng dòng lệnh theo từng phần. File đầu vào là dữ liệu đặc trưng theo cấu trúc AWID, khác với CSV tóm tắt xuất ở cuối phiên.

### 3. Đọc kết quả và đối chiếu

Chỉ vào **2. Đọc kết quả**, sau đó mở **Chi tiết kết quả**. Có thể chạy lại với `AWID-CLS-R-Tst-demo-1000.csv` có nhãn ở cột 155. Cột này chỉ dùng đối chiếu. Kiểm tra bằng FileAnalyzer cho thấy cả 1.000 dòng giữ nguyên lớp dự đoán và điểm số khi bỏ nhãn. Bằng chứng trên máy nằm ở `work/awid-test-search/demo-154-vs-155.json`.

| Nhóm | Số dòng theo nhãn gốc | Số dòng AI xếp vào nhóm | Số dòng xếp đúng |
|---|---:|---:|---:|
| Bình thường | 250 | 500 | 250 |
| Flooding | 250 | 0 | 0 |
| Giả mạo | 250 | 250 | 250 |
| Chèn gói | 250 | 250 | 250 |

> AI đánh dấu 500 dòng cần xem xét. Khi so với nhãn gốc, em thấy cả 250 dòng Flooding trong mẫu này đều bị xếp vào nhóm Bình thường. Vì vậy, số 0 ở Flooding cho biết AI không nhận ra mẫu nào thuộc nhóm đó. Đây là một hạn chế em cần báo cáo.

Mở **Cảnh báo** và lọc theo nguồn Offline để giải thích cách gộp nhiều dòng thành sự kiện cần xem xét. Số dòng dự đoán bất thường không cho biết số cuộc tấn công. Sang **Báo cáo**, chọn đúng phiên → **Tóm tắt kết quả → CSV → Tạo báo cáo → Lưu file về máy**. Muốn đối chiếu từng dòng, xuất **Chi tiết kỹ thuật** cho phiên có nhãn và xem `source_row`, `expected_class_id`, `class_id`.

### Nếu thầy hỏi vì sao 75% khác 98,32%

> Mẫu trình diễn có 750 trên 1.000 dòng đúng. Em chọn đều bốn nhóm và lấy các dòng đầu, nên mẫu này không đại diện cho toàn tập. Trong toàn bộ 575.643 dòng Test, có 530.785 dòng bình thường. Độ chính xác chung đạt 98,32%, nhưng mô hình chỉ nhận đúng 66,37% số dòng Flooding. Em chưa kiểm chứng hiệu quả trên mạng Wi-Fi độc lập.

Xem `work/awid-test-search/20261212-145359/evaluation.json` và [phạm vi kiểm chứng](INDEPENDENT_VALIDATION.md). Không suy ra nguyên nhân cụ thể của từng dự đoán sai chỉ từ bảng đếm.

### Nếu thầy muốn xem file gói tin

Chọn `work/offline-samples/wpa2linkuppassphraseiswireshark.pcap` từ [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures#wifi--wireless-lan-captures--80211). Công cụ dùng TShark đọc 16 khung Wi-Fi đã ghi và trích xuất đặc trưng. File không có nhãn đối chứng để tính độ chính xác. Nếu phát lại theo thời gian, giới thiệu riêng chế độ Replay. Đóng cửa sổ ứng dụng khi trình bày xong.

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
