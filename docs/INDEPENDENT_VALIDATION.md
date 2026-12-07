# Bổ sung kiểm thử dữ liệu sau khi hoàn thành ứng dụng

Hiện nhóm xác nhận không có dữ liệu độc lập. Không tìm thấy `data/AWID-CLS-R-Tst.csv`, archive dataset hoặc cache test trong các vị trí project sử dụng; `work/phase7_awid_test_evaluation.json` ghi **not_run / input_unavailable / metrics=null**. Không download hoặc train để lấp chỗ trống này.

## Phân biệt ba loại bằng chứng

| Nguồn | Có thể kết luận |
|---|---|
| CONTRACT fixtures | Kiểm tra code, schema, queue, lỗi, model thật được gọi và tài nguyên. Không tính hiệu quả phát hiện thật |
| AWID Test có sẵn sau này | Kết quả trên benchmark AWID đó, sau kiểm tra không trùng train. Không tự biến thành bằng chứng mạng độc lập/nhà riêng |
| Traffic được thu/labeled độc lập | Chỉ đánh giá trong phạm vi provenance, nhãn, capture path, thời gian/mạng và phân bố được cung cấp, sau đối chiếu mapping |

## Chuẩn bị bộ dữ liệu mới

1. Ghi manifest: chủ sở hữu/quyền thu, thời gian, môi trường, AP/BSSID được phép, adapter/driver/Npcap hoặc OS, kênh, link type, TShark version, snaplen, số frame, SHA-256 và cách ẩn danh. Không đưa payload/định danh nhạy cảm vào repo công khai.
2. Giữ nhóm test riêng theo phiên thu/thời gian/thiết bị/mạng, kiểm tra trùng lặp với train và các lượt tuning. Không điều chỉnh ngưỡng dựa vào chính tập test cuối rồi báo nó là holdout.
3. Cần Normal đủ dài để đo false alarm và từng nhóm tấn công có nhãn đáng tin cậy. Dùng capture đã được cấp phép/labeled; ứng dụng không cung cấp phát tấn công, injection hoặc deauthentication.
4. CSV phải theo AWID 2 chuẩn 154/155 cột. Nhãn cuối chỉ nhận nhóm AWID được parser hỗ trợ; xem `csv_analysis.py` và `FEATURE_MAPPING.md`. Không đổi tên cột flow CSV để giả làm AWID. PCAP không chứa ground truth của classifier.
5. Để kiểm chứng extractor, chuẩn bị **cặp PCAP/PCAPNG và AWID CSV của cùng từng frame, cùng thứ tự** được tạo từ pipeline tham chiếu có nguồn gốc. Lưu frame number/timestamp, loại field có thể lặp, version dissector. Không so sánh hai capture khác nhau hoặc bỏ frame không khớp.

## Chạy đánh giá không sửa model

AWID Test đã có trên ổ đĩa, không upload file lớn qua web:

```powershell
cd D:\AnToanMangKhongDay-main
.\.venv\Scripts\python.exe -B scripts\evaluate_input.py 'D:\du-lieu\AWID-CLS-R-Tst.csv' --scope awid-test --chunk-rows 512 --output work\awid-test-result-01.json
```

Dữ liệu do nhóm thu độc lập (đường dẫn dưới đây chỉ là ví dụ):

```powershell
.\.venv\Scripts\python.exe -B scripts\evaluate_input.py 'D:\du-lieu\heldout-awid.csv' --scope user-declared-independent --provenance 'Phien thu, ngay, mang duoc phep, nguon nhan, cach kiem tra khong trung train' --output work\independent-result-01.json
```

Output mới không ghi đè file có sẵn. CLI dùng cùng FileAnalyzer/engine, chunking và conversion gốc; không giữ toàn bộ dự đoán hay train/ghi pickle. Báo cáo ghi hash input/model/schema, số mẫu thiếu dữ liệu/low confidence, coverage, confusion matrix (hàng nhãn thật/cột dự đoán), precision/recall/F1 từng lớp, accuracy/macro F1 và false alarm/miss nhị phân. Mẫu thiếu dữ liệu bị loại khỏi mẫu số metric và được đếm riêng; low confidence vẫn có trong metric. Precision/recall/F1 không xác định được biểu diễn 0 theo hợp đồng, cần đọc support. Không đánh đồng metric trên ít mẫu có coverage thấp với toàn traffic.

`--scope user-declared-independent` chỉ ghi **khai báo của người cung cấp**, `independence_verified=false` vẫn giữ cho đến review provenance/overlap. CLI phân tích được PCAP/PCAPNG nhưng **không tạo nhãn để tính accuracy**; dùng CSV có ground truth đã kiểm chứng cho metrics. Thất bại/thiếu input trả status rõ ràng và exit khác 0, không báo pass.

## Kiểm chứng 75 đặc trưng trước khi dùng thực tế

- Lấy indices/thứ tự từ `model_features.pkl`; xem `backend/app/core/data/awid2_schema.json` và [FEATURE_MAPPING](FEATURE_MAPPING.md). Không suy luận ý nghĩa chỉ từ feat_N.
- So sánh từng frame của cặp tham chiếu sau cùng preprocessing numeric/hex float32; NaN so theo missingness, không đổi thành 0. Ghi mismatch theo cả 75 field, đơn vị/mask và số frame; giữ ví dụ sai có giới hạn.
- Kiểm tra Radiotap/raw 802.11, capability bits, sequence rename, boolean/hex, TPC reserved-byte, trường lặp và packet truncation. Cặp toàn NaN không chứng minh mapping đúng.
- Chỉ mở gate empirical parity khi không còn mismatch không giải thích được. Unit tests đã kiểm tra schema/conversion/extraction contracts, **chưa thay được cặp dữ liệu thật này**. Hiện project chưa có CLI tự chứng nhận paired parity.

## Bổ sung bài test và báo cáo kết quả

Hai integration gate có thể nhận đường dẫn thật, không tự tải dữ liệu:

```powershell
$env:WIFI_SENTINEL_TEST_CSV = 'D:\du-lieu\heldout-awid.csv'
$env:WIFI_SENTINEL_TEST_PCAP = 'D:\du-lieu\heldout-wifi.pcapng'
.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work\independent-tests
```

Hai gate này xác minh khả năng xử lý/parity của phần mềm, không tự kiểm tra provenance hoặc benchmark đủ các nhóm tấn công. Chạy CLI metrics riêng trên CSV có nhãn. Tổng hợp coverage, per-class support/metrics, false alarm/miss, packet drops, tài nguyên, latency đúng ranh giới; giữ kết quả thất bại và ngữ cảnh. Báo cáo phải nêu lệch miền AWID WEP so với mạng đích.

Physical Live cần bước nghiệm thu riêng trên adapter hỗ trợ và mạng đã cấp phép: xác minh raw 802.11 thật, BSSID/kênh, Start/Stop, no-traffic, drop counters, child cleanup và khôi phục mode. Không ghi Live pass chỉ vì Replay/test double pass. Không thay driver trong nhiệm vụ Phase 7 hiện tại.
