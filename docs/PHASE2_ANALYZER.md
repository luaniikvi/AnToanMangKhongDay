# Phase 2 — CSV & PCAP/PCAPNG Analyzer

Đây là bộ phân tích **offline**, dùng lại AI Inference Engine của Phase 1. Phase 2 cung cấp dịch vụ Python và CLI; Phase 3 đã bổ sung [API và database](PHASE3_BACKEND.md) gọi lại chính bộ phân tích này. Giao diện, Replay và Live Monitoring thuộc các phase sau. Không train, tải dataset hoặc ghi lại model.

## Chạy trên Windows

Đứng tại `D:\AnToanMangKhongDay-main`. Dùng môi trường `.venv` hiện có; không cần cài thêm thư viện cho Phase 2. Đọc PCAP offline không cần quyền Administrator hoặc Npcap. TShark đã được tìm thấy tại `D:\Wireshark\tshark.exe`, phiên bản 5.0.0.

Các đường dẫn `D:\du-lieu\...` dưới đây là ví dụ, cần thay bằng file thật của bạn:

```powershell
.\scripts\run_analysis.ps1 "D:\du-lieu\AWID-mau.csv"
.\scripts\run_analysis.ps1 "D:\du-lieu\wifi.pcapng" --inspect
.\scripts\run_analysis.ps1 "D:\du-lieu\wifi.pcap" --tshark "D:\Wireshark\tshark.exe" --chunk-rows 512
```

Launcher dùng Python trên D:, đặt TEMP/TMP/pip cache tại project trên D:, tắt bytecode và giới hạn các thư viện tính toán ở hai luồng. Nó không di chuyển Python gốc hoặc cài driver. Có thể gọi Python trực tiếp khi không dùng launcher:

```powershell
.\.venv\Scripts\python.exe -B scripts/analyze_file.py "D:\du-lieu\AWID-mau.csv" --output "D:\AnToanMangKhongDay-main\runtime\reports\lan-phan-tich-1.csv"
```

TShark được tìm theo: tham số `--tshark`, biến `WIFI_SENTINEL_TSHARK`, PATH, `D:\Wireshark`, rồi đường dẫn Wireshark chuẩn trên C:. Đường dẫn được truyền bằng danh sách tham số `shell=False`, không ghép thành lệnh shell.

Mặc định kết quả nằm trong `runtime/reports/<tên-file>-<thời-gian>.csv`. Chương trình không ghi đè file đã có. JSON tóm tắt in ra stdout; tiến độ tối đa khoảng 1 lần/giây in ra stderr. Exit code: 0 thành công, 2 lỗi, 130 người dùng dừng.

## CSV nào dùng được?

- **AWID 2 / AWID-CLS-R**: 154 cột đặc trưng, hoặc 155 cột với nhãn ở cuối. Chấp nhận không header; nếu có header thì phải đúng bảng cột gốc. Không tự đổi thứ tự cột positional.
- Dữ liệu đã trích xuất: dùng `--csv-layout features`; file bắt buộc có đúng 75 header `feat_N` của artifact, tùy chọn thêm `class` cuối. Engine sắp xếp theo artifact. Đây là một khai báo schema rõ ràng, không phải bộ chuyển đổi CSV bất kỳ.
- Nhãn hỗ trợ: normal/flooding/impersonation/injection, hoặc ID 0–3. Có thể dùng chữ hoa/thường. Nhãn lạ, nhãn trống hoặc tên subattack không tự động được gộp.
- UTF-8, có thể có BOM; dấu phẩy phân cột, một record trên một dòng. CSV chứa trường nhiều dòng không được hỗ trợ. Không bỏ qua dòng lỗi, tự pad hoặc cắt bớt cột.
- `?` và trường trống là thiếu dữ liệu; giữ NaN. Kiểm tra số/hex, số vô hạn/overflow và thứ tự đúng qua engine cũ. Mẫu không có đặc trưng quan sát được trả `insufficient_data`, không có nhãn hay score.

Đủ 154/155 cột và đọc được số chỉ chứng minh hợp đồng cấu trúc. Với file không header, người cung cấp phải xác nhận nguồn là AWID 2. Công cụ không thể suy ra ý nghĩa của 154 số bất kỳ. AWID3, CIC-Bell-DNS, WSN-DS và CSV IP flow cần model/schema riêng; không được đổi tên cột rồi đưa vào model này.

CSV có nhãn tạo confusion matrix 4x4, precision/recall/F1 từng lớp, accuracy và macro F1 bằng bộ đếm nhỏ. Báo rõ số hàng được chấm, số hàng thiếu dữ liệu bị loại và tỷ lệ bao phủ. Có tính dự đoán `low_confidence` và ghi rõ điều đó. Nhãn trong input không tự chứng minh đây là dữ liệu độc lập; không lấy kết quả dự đoán làm ground truth. CSV không nhãn và PCAP không tạo accuracy giả.

## Điều kiện PCAP/PCAPNG

1. Kiểm tra magic, header/record/block length, byte order, link type, interface ID, số gói và khung bị cắt bởi snaplen. Hỗ trợ PCAP micro/nanosecond, little/big endian; PCAPNG nhiều section, IDB, EPB, PB và SPB. Chỉ đọc metadata cố định, không giữ payload.
2. Chấp nhận link type **105 = IEEE 802.11** hoặc **127 = Radiotap + 802.11**. Từ chối Ethernet/IP và file khai báo lẫn interface không phải Wi-Fi, kể cả interface chưa được dùng. Không diễn giải Ethernet thành Wi-Fi.
3. Kiểm tra TShark **5.0.x**, inventory trường và kiểu dữ liệu cần thiết. Phiên bản khác phải xác minh riêng trước khi mở gate, không tự chọn alias gần giống. Probe được cache theo executable và danh sách trường trong cùng wrapper.
4. Đọc `-r`, `-T fields`, tắt name resolution, decryption và WLAN defragmentation. Không có lệnh capture, chọn adapter, đổi monitor mode hay tự nâng quyền.
5. Mỗi record phải có frame 802.11 thực sự được giải mã, số frame tuần tự và không bị TShark đánh dấu malformed. Frame bị snaplen cắt bị từ chối. Trường lặp gây mơ hồ bị từ chối thay vì lấy giá trị đầu.
6. Áp dụng [mapping đủ 75 đặc trưng](FEATURE_MAPPING.md). Khôi phục bit capability cũ và byte TPC theo nguồn Wireshark, không đặt giá trị giả. Raw 802.11 không có Radiotap giữ NaN cho trường radio và ghi cảnh báo giảm thông tin.
7. Batch/chunk đi vào engine đang nạp sẵn. Tất cả kết quả mang `mode=offline`, source frame/dòng, timestamp gốc nếu có, checksum và chất lượng dữ liệu. Không phát cảnh báo bảo mật hoặc giả lập giám sát trực tiếp.

Một file PCAP lấy từ máy đang kết nối Wi-Fi có thể chỉ chứa Ethernet do driver cung cấp; file đó **không tương thích**. Việc đọc được file 802.11 cũng chưa chứng minh model AWID 2 hữu ích trên WPA2/WPA3 hoặc Wi-Fi gia đình.

## Tiến độ, giới hạn và lỗi

- Mặc định 512 record/chunk, tối đa 4096; tối đa 8 MiB byte đầu vào/chunk. Có thêm một record đang được kiểm tra và overhead của Python/pandas; giới hạn byte input không phải giới hạn RSS tuyệt đối.
- Một dòng input/TShark tối đa 256 KiB; queue stdout 8 dòng, mỗi dòng có giới hạn byte; stderr giữ tối đa 16 KiB. Queue có backpressure. Kết quả chỉ giữ một chunk, không giữ toàn bộ file trong RAM.
- CSV đọc tại chỗ tối đa 8 GiB, capture tối đa 500 MiB, tối đa 10 triệu record theo cấu hình mặc định. Không sao chép file capture vào kho runtime. Quota tổng cho upload/capture của ứng dụng thuộc Phase 3/5, chưa được tuyên bố đã có.
- Timeout mặc định TShark 30 giây không có output, 600 giây toàn tiến trình. Lỗi, hủy hoặc đóng iterator sẽ terminate/kill khi cần, wait và đóng pipe/thread. Không suy diễn lỗi tool thành lỗi driver/adapter.
- CSV báo byte đã đọc; PCAP báo byte frame đã đọc (không bao gồm header container), đồng thời có tổng số packet qua preflight. Phần trăm chunk là tiến độ xử lý, chưa phải xác nhận thành công cuối cùng.
- Hash SHA-256 nguồn được đọc theo block trước phân tích. Size/mtime/inode được kiểm tra khi kết thúc; file thay đổi làm job thất bại. Đây không phải cơ chế snapshot chống sửa file có chủ đích.
- Kết quả từng chunk là tạm thời tới khi iterator kết thúc. File lỗi ở đoạn cuối vẫn làm toàn bộ run thất bại. Export ghi file `.part` riêng, chỉ công bố file mới khi phân tích xong; lỗi/hủy/quota sẽ dọn file tạm. Dùng hard link để công bố không ghi đè: filesystem đích phải hỗ trợ hard link (NTFS trên Windows).
- Quota export 100 MiB: tổng file trong thư mục reports mặc định (một process xuất tuần tự) và giới hạn mỗi lần xuất. Với đường dẫn ngoài reports do người dùng chọn, chỉ áp dụng giới hạn mỗi file; không quản lý/xóa dữ liệu khác ở đó. API admission nhiều process chưa nằm trong Phase 2.

Các mã lỗi chính: `csv_schema`, `csv_width`, `unknown_label`, `incompatible_values`, `wrong_link_type`, `invalid_capture`, `truncated_frames`, `not_80211`, `malformed_frame`, `ambiguous_field`, `missing_tshark`, `unsupported_tshark`, `field_mapping`, `tool_timeout`, `tool_failed`, `report_quota`, `input_changed`, `cancelled`. Lỗi không bao giờ được đổi thành dự đoán Normal.

## Dùng dịch vụ Python

```python
from contextlib import closing
from backend.app.core.file_analysis import FileAnalyzer

analyzer = FileAnalyzer()  # shared get_inference_engine(), không train
run = analyzer.run(r"D:\du-lieu\wifi.pcapng")
with closing(run.iter_chunks()) as chunks:
    for chunk in chunks:
        # Xử lý/lưu từng chunk, không list() toàn bộ dữ liệu.
        for row in chunk.rows():
            print(row["source_row"], row["predicted_label"], row["status"])
assert run.summary["status"] == "complete"
```

Lớp này chạy đồng bộ. Phase 3 gọi nó trong một background worker, giới hạn số job và không chặn event loop. Mỗi AnalysisRun chỉ được tiêu thụ một lần. Các chunk chưa hoàn tất không được đưa thành cảnh báo; Phase 3 chỉ hỗ trợ review alert do người dùng yêu cầu từ kết quả hoàn tất, còn tự tổng hợp cảnh báo thuộc Phase 6.

## Kiểm thử và bằng chứng

```powershell
.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase2-check
.\.venv\Scripts\python.exe -B scripts/verify_phase2.py --contract
```

`--contract` dựng file test được ghi rõ CONTRACT để đo I/O/RAM, dùng TShark thật và model thật. Không gửi gói ra mạng, không tạo tấn công, không dùng kết quả làm bằng chứng phát hiện đúng. Muốn kiểm tra dữ liệu tự cung cấp, dùng `--csv`/`--pcap`; biến `WIFI_SENTINEL_TEST_CSV` và `WIFI_SENTINEL_TEST_PCAP` bật test tương ứng.

Kết quả kiểm thử và số đo cuối cùng được ghi trong [PROGRESS.md](../PROGRESS.md). Còn chờ dữ liệu độc lập có nhãn và cặp PCAP/AWID CSV đáng tin cậy để đánh giá hiệu quả và kiểm tra parity thực nghiệm. Live Monitoring bắt buộc trong lộ trình nhưng chưa thuộc phase này.
