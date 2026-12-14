# Báo cáo kiểm thử WiFi Sentinel AI · 14/12/2026

## Đọc kết quả phân tích

Trong bản chạy riêng, cả 14 CSV và hai PCAP hợp lệ đã hoàn tất. File D01 bị từ chối tại khung 21 như dự kiến. File 02 hiện tên Flooding và số dòng được đánh dấu ngay cả khi AI đoán đúng toàn bộ. File 05 báo bỏ sót. File 06 tách số dòng theo ba nhóm dự đoán bất thường khỏi số dòng đúng so với đáp án. Các bản không nhãn không hiện điểm đúng sai. Kiểm tra lại sáu file chính sau khi điều chỉnh độ rộng thẻ kết quả.

Đợt hồi quy tập trung đạt 51/51 trong 82,68 giây. Lượt cuối kiểm tra lại 36 trường hợp giao diện và trình bày, đều đạt trong 29,86 giây. Hai lượt có kiểm thử trùng nhau. Xem `work/wids-audit/read-results-regression.xml`, `read-results-final-check.xml` và ảnh trong `read-results-final/`. SHA-256 mô hình và danh sách đặc trưng giữ nguyên.

## Kiểm tra giao diện phục vụ bảo vệ

Sau khi thu gọn phạm vi trình bày, 46 kiểm thử tập trung đều đạt trong 81,53 giây. Kết quả ở `work/wids-audit/ai-scope.xml`. Lần chạy riêng với file C02 đọc đủ 1.180 khung, hiển thị hai tab **Khung và thiết bị** và **Biểu đồ**. Đã kiểm tra danh sách điểm phát, địa chỉ thiết bị, sáu nhóm biểu đồ và nội dung bài học. SHA-256 của hai tệp mô hình giữ nguyên.

## Kiểm tra bổ sung cho người dùng mới

Sau khi chỉnh giao diện, 46 kiểm thử trong `test_qt_desktop.py`, `test_desktop_presentation.py`, `test_desktop.py` và `test_wids.py` đều đạt trong 76,93 giây. Kết quả lưu ở `work/wids-audit/ux-acceptance.xml`. Đây là đợt kiểm thử tập trung, tách riêng với lần chạy toàn bộ bên dưới. SHA-256 của cả hai tệp pickle giữ nguyên.

| Dữ liệu trên máy | Kết quả quan sát được trong bản chạy riêng |
|---|---|
| Nút **Thử với file mẫu** | Chọn sẵn `06-nhan-goc.csv`. Chỉ phân tích khi bấm bắt đầu. AI khớp 80/100 dòng và bỏ sót 20 dòng Flooding. Cảnh báo hiển thị tên nguồn có chữ Mẫu AWID. |
| `05-nhan-goc.csv` | AI xếp cả 20 dòng vào nhóm bình thường. Thẻ kết quả báo 20 dòng sai. Bảng đối chiếu ghi Bỏ sót. |
| `01-Nap-file/06.csv` | Không có nhãn gốc. Ẩn phần chấm đúng sai. Nút xem nhóm mở đúng các dòng AI đã chọn. |

Đã xem giao diện ở 1280×880 và 1000×720. Ảnh lưu ở `work/wids-audit/usability-new/`. Các file có dòng trùng nhau và được chọn để minh họa. Chưa đo mức dễ sử dụng với người dùng mới và không bật thu Wi-Fi trực tiếp.

## Kết luận và phạm vi

Ứng dụng hỗ trợ demo Offline trên Windows, kiểm tra sai số theo nhãn, giải thích theo lớp và đối chiếu khung khi có metadata. Không huấn luyện, thay artifact, thay nhãn, chỉnh ngưỡng mô hình, tải dataset, mở phiên Live thật, thay driver hoặc xuất bản. Mọi số đo dưới đây là phép đo cục bộ. Bằng chứng chi tiết trong `work/wids-audit/` trên máy này.

| Ưu tiên | Công việc | Kết quả |
|---|---|---|
| P0 | Audit, mô hình, XAI, bộ lọc, sai số, hồi quy | Đã triển khai, chạy dữ liệu cục bộ và kiểm thử. Kết quả trước/sau giữ nguyên trong phạm vi đối chiếu |
| P0 | Hợp lệ dữ liệu | Đã kiểm SHA, nhãn, trùng nguyên văn nội bộ Test. Chưa xác minh nguồn nhà phát hành, trùng với Train và tính độc lập |
| P1 | Khung 802.11, cảnh báo, bài học | Đã kiểm tra trên desktop, capture mẫu và hợp đồng. Thiếu cặp PCAP–CSV chuẩn độc lập |
| P1 | Live | Đã kiểm tra phần mềm và chẩn đoán chỉ đọc. Chưa nghiệm thu phần cứng |
| P2 | Tổng quan Wi-Fi, giao diện, bảo vệ | Đã kiểm tra trên Qt với bản ghi có sẵn. Biểu đồ sử dụng dữ liệu còn lưu của phiên hoàn tất |

## 1. Bảo toàn mô hình và tính tương đương

| Tệp | SHA-256 trước và sau, giống nhau |
|---|---|
| saved_models/wifi_ids_lgbm.pkl | `96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9` |
| saved_models/model_features.pkl | `44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88` |

Kiểm tra ban đầu bằng Get-FileHash, các mốc trong hashes.log, đối chiếu thêm bằng evaluator. Không sửa file_manager, mã chuyển số/hex, preprocessing, bảng schema AWID, thứ tự 75 cột hoặc bốn lớp. Việc đọc các trường Wi-Fi tùy chọn và sao chép đầu vào sau chuẩn hóa phục vụ xem bằng chứng. Không thêm trường vào booster.

- baseline2.json được tạo trước khi sửa. So từng SHA nguồn, số dòng, nhãn thật, tên lớp AI và **cả bốn điểm không làm tròn** sau thay đổi. Khớp 1.596/1.596 lượt trên 14 tệp theo parity.json. Trong đó 12 CSV gồm 400 lượt có lặp lại các dòng demo. Hai PCAP gồm 1.180 và 16 khung. Không coi đây là 1.596 mẫu độc lập. wpa-Induction.pcap bị từ chối ở khung 21 cả hai lần, không tính là phiên hoàn tất.
- XAI kiểm đủ 4 × 76 giá trị, vector 75 float32, đóng góp + nền so với raw, softmax so với điểm gốc. Năm mẫu của file 06, gồm đủ bốn nhóm dự đoán, sai lệch tổng lớn nhất 1,78 × 10⁻¹⁴. Thời gian gọi khoảng 92–105 ms/mẫu sau khi nạp mô hình trong lần đo này. Xem thêm xai-examples.json và [phân tích hai mẫu](DEFENSE_GUIDE.md). Không dùng importance toàn cục thay thế.
- Không có nhãn thì không tính chỉ số. Mẫu toàn thiếu không được dự đoán Normal. Không còn vector sau khi cache bị loại thì trả lý do. Lịch sử không đủ để dựng lại XAI.

## 2. Kết quả chạy lại AWID-CLS-R Test

Chạy scripts/evaluate_input.py với phạm vi awid-test trên `work/awid-test-search/files/AWID-CLS-R-Tst.csv`, 280.706.676 byte, SHA-256 `78e65dddafc692b3721a6ec25a88ed05ad3ef22bbb2acfcafbad43753bbc1746`. Bản mirror Kaggle zhiqingcui/awidclsr v1 đã có trên máy. Kết quả trong evaluation.json, exit 0. Cả ma trận và tất cả khóa chỉ số có trong báo cáo 12/12 đều khớp. Không kết luận cải thiện AI.

| Thật ↓ / AI → | Normal | Flooding | Impersonation | Injection | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Normal | 526.567 | 99 | 4.119 | 0 | 98,98% | 99,21% | 99,09% |
| Flooding | 2.723 | 5.374 | 0 | 0 | 98,19% | 66,37% | 79,20% |
| Impersonation | 167 | 0 | 19.912 | 0 | 82,86% | 99,17% | 90,28% |
| Injection | 2.544 | 0 | 0 | 14.138 | 100,00% | 84,75% | 91,75% |

- 575.643 dòng, 565.991 đúng, 9.652 sai, 0 thiếu toàn bộ, 1.140 điểm thấp vẫn được tính. Accuracy **98,3233%**, Macro-F1 **90,0812%**, Weighted-F1 **98,2919%**.
- Nhị phân Normal và ba lớp còn lại. FP là 4.218/530.785 Normal, khoảng 0,7947%. FN là 5.434/44.858 dòng tấn công, khoảng 12,1138%. Các số này tính theo dự đoán dòng, khác số cảnh báo sau gom nhóm.
- Flooding bỏ sót 2.723/8.097 dòng, khoảng 33,63%. Trong file demo 06 chọn lọc, 20 trong 40 dòng Flooding bị bỏ sót. Không ngoại suy tỷ lệ demo ra dataset hoặc mạng thật.
- test-duplicates.json ghi nhận 575.643 giá trị SHA-256 khác nhau trên phần byte trước dấu phẩy cuối của từng bản ghi. Không có 154 trường trùng nguyên văn trong tệp này. Timestamp và định danh có thể khiến những khung gần giống vẫn khác byte. Chưa kiểm trùng 75 trường sau xử lý hoặc nhóm theo phiên giữa Train và Test.
- Cần Train đúng nguồn hoặc dấu vân tay kèm mô tả tách tập, các phiên độc lập với thiết bị, thời gian, nhãn và quyền sử dụng rõ ràng. Đối chiếu theo dòng, vector chuẩn hóa và nhóm phiên. Tách hẳn tập cuối khỏi điều chỉnh. Xem [kế hoạch đánh giá](INDEPENDENT_VALIDATION.md).

## 3. Kiểm thử thực thi

| Lượt chạy | Bằng chứng | Kết quả và phạm vi |
|---|---|---|
| P0 ban đầu | p0.xml | 123 đạt, 2 bỏ qua, 2 lỗi ở bước dọn dữ liệu của test mới. API trả 409 đúng khi còn cảnh báo chưa xử lý. Sửa bài kiểm thử, giữ nguyên bảo vệ dữ liệu |
| Toàn bộ tests | regression.xml | **344 đạt, 2 bỏ qua, 0 lỗi** trong 514,96 giây. Gồm CLI, schema, dữ liệu thiếu, upload sai, lịch sử, SQLite, WebSocket, PCAP/PCAPNG, Replay, hợp đồng Live, cảnh báo, báo cáo, web, Tk và Qt |
| Qt và WIDS sau chỉnh bảng | wids-final.xml | **16/16 đạt** trong 76,52 giây. Kiểm tra đối chiếu sklearn, bộ lọc, bốn lớp, metadata, hết cache, giao diện và đóng phiên. Đây là tập con, không cộng thêm vào tổng trên |
| Đối chiếu legacy riêng | legacy-mirror.xml | Test CSV bị bỏ qua trong lượt mặc định được chạy riêng với biến WIFI_SENTINEL_TEST_CSV trỏ mirror, 1/1 đạt trong 12,83 giây. So 4.096 dòng đầu bằng preprocess_for_inference và predict_proba, đối chiếu nhãn và điểm thắng |
| Qt Windows thực | verified-ui/ | Nạp CSV 06 có nhãn, lọc bỏ sót, chuyển lớp và Top, mở bảng lỗi, đọc capture Nokia, xem AP, biểu đồ, xem bài học, dừng sạch |

Hai skip mặc định là thiếu CSV và capture độc lập do người dùng cung cấp. Chạy lại CSV bằng mirror chỉ xác nhận tương thích. PCAP Nokia và WPA2 công khai không có nhãn. Luồng PCAPNG dùng fixture cấu trúc trong tests. Các trường hợp trường thiếu và nhãn giả lập trong kiểm thử hợp đồng chỉ xác minh phần mềm. Không sinh traffic hoặc báo động để trình diễn.

Nokia cho 698 Management, 394 Data, 88 Control, một cấu hình AP và bốn địa chỉ đơn hướng quan sát. Không diễn giải thành bốn máy đang kết nối. Khung thiếu Radiotap không có RSSI hay tần số suy đoán.

## 4. Live và vận hành

hardware.json và wifi2.json ghi 9 interface, Intel Wi-Fi 6 AX201 160MHz ở Wi-Fi 2, kênh 52 lúc kiểm, managed, Npcap đang chạy, raw 802.11 bật, AdminOnly tắt. TShark và Dumpcap được tìm thấy trên D:. WlanHelper báo monitor_unsupported, Dumpcap liệt kê EN10MB và DOCSIS. Chưa kiểm tra quyền thu bằng phiên thật. Không kết luận phần cứng vĩnh viễn không thể hỗ trợ.

Đã chạy hợp đồng Start/Stop, hotplug, lỗi driver/công cụ, không có dữ liệu, sai kênh, chất lượng, cleanup và Replay. Chưa có Start được ủy quyền trên mạng thật trong đợt này. Cần adapter và driver báo hỗ trợ, phạm vi được phép, kênh/BSSID, khung WLAN giải mã được, rồi đo độ trễ, số gói mất, xác nhận đóng tiến trình và khôi phục. Xem [Live guide](LIVE_MONITORING_GUIDE.md).

## 5. Tài nguyên và hiệu năng

| Phép đo | Thời gian | CPU | Bộ nhớ đỉnh |
|---|---:|---:|---:|
| CLI full Test, 512 dòng/lô | 749,62 s gồm nạp, 736,20 s phân tích | 916,59 s | 151.064.576 byte |
| Đối chiếu 14 file sau chỉnh sửa | Không đo riêng wall | 25,73 s | 161.288.192 byte |
| Qt thực, lần cuối, tiến trình ứng dụng | Không đo riêng wall | 34,05 s | 403.484.672 byte |
| Đọc 8.192 dòng đầu để đo chi phí metadata | 11,13 s đến khi dừng đọc, riêng tổng quan 0,687 s | 26,22 s gồm import | 185.004.032 byte |

Trong phép đo 8.192 dòng, trích metadata và ghi cache tốn 0,643 s, phần dữ liệu lưu 6.400.474 byte. Đây là phép đo từng phần, không phải kết quả đánh giá toàn tệp. Xem performance.json và overhead.json. Đỉnh bộ nhớ dùng chỉ số peak working set của từng tiến trình Python, không cộng tiến trình con.

Lượt CLI 12/12 từng chạy 394,67 s. Lượt mới lâu hơn, có chạy đồng thời kiểm thử và tác vụ khác. Chưa có so sánh cùng tải, không thể khẳng định không suy giảm hiệu năng hoặc gán toàn bộ chênh lệch cho XAI. XAI chỉ tính khi yêu cầu. Không dùng số đo Offline để suy độ trễ thu thật.

Ảnh chụp dung lượng trong khi kiểm thử gồm .venv 499.879.245 byte, saved_models 13.719.875 byte, runtime 1.299.177 byte, backend 700.020 byte, desktop 247.430 byte và work 504.018.562 byte gồm cả Test. Các số này theo thư mục tại thời điểm đo, không bao gồm Python hệ thống, Wireshark, thư mục lồng trùng và phần mềm khác. Không chứng nhận giới hạn tài nguyên cho mọi tải.

## 6. Danh mục thay đổi

- Lõi trong backend/app/core gồm inference.py, analysis_types.py, file_analysis.py, pcap_analysis.py, tshark.py. Các chức năng giải thích và xem khung nằm trong explanations.py, frame_view.py và wireless.py.
- Dịch vụ và API trong backend/app gồm main.py, api/schemas.py, services/jobs.py, services/streaming.py, services/evidence.py mới, database/queries.py, database/schema.sql và database/store.py.
- Qt gồm desktop/qt_pages.py, desktop/inspection.py và desktop/wireless.py. Không đổi framework hoặc thêm workspace cấp cao. Bản web và Tk giữ giao diện cũ.
- Kiểm thử gồm tests/test_qt_desktop.py và tests/test_wids.py. Tài liệu gồm README.md, PROJECT_PLAN.md, PROGRESS.md, docs/PROJECT_AUDIT.md, PROJECT_ARCHITECTURE.md, TEST_REPORT.md, KNOWLEDGE_MAPPING.md, DEFENSE_GUIDE.md, DEMO_SCENARIO.md, DESKTOP_GUIDE.md, LIMITATIONS.md. Các log, ảnh và bản đối chiếu cục bộ nằm dưới work/wids-audit.
- Sửa tham số ascending bị bỏ qua ở API lịch sử, tránh trả kết quả chẩn đoán card cũ vào lựa chọn mới, xóa trạng thái xác nhận khi đổi card, tránh hiển thị kết quả lọc cũ và sửa bảng ma trận bị lệch cột. Không thay đổi chính sách gom cảnh báo.

## 7. Chạy lại

Mở shortcut hoặc start.bat từ root. Dùng [kịch bản demo](DEMO_SCENARIO.md). Để kiểm tra phần mềm, dùng PowerShell tại root với môi trường đã cài. Đường dẫn runtime thử nghiệm và dữ liệu giữ trên D:.

```powershell
$env:TEMP = $env:TMP = "$PWD\work\server-temp"
$env:QT_QPA_PLATFORM = 'windows'
.\.venv\Scripts\python.exe -B -m pytest -p no:cacheprovider -q tests
.\.venv\Scripts\python.exe -B scripts\evaluate_input.py work\awid-test-search\files\AWID-CLS-R-Tst.csv --scope awid-test --provenance "Existing mirror, overlap unknown"
```

Không gọi main.py mặc định. Không chạy capture hay cài driver để lặp lại các kiểm thử trên.
