# Kiểm thử và đối chiếu yêu cầu WiFi Sentinel AI 0.8.0

## Tinh gọn chín trang Qt ngày 16/12/2026 · Mốc `b9c583d`

Kali Linux trên VMware, môi trường `.venv` có sẵn, dữ liệu thử tách khỏi lịch sử người dùng. [Bảng đối chiếu từng trang](DESKTOP_HANDOVER.md) và [PDF 12 trang](work/unslop-review-d470_f3h/doi-chieu-giao-dien.pdf) ghi rõ phần đã thử. Mục 188 bài bên dưới là lần kiểm thử của đợt trước.

| Hạng mục | Trạng thái và bằng chứng |
|---|---|
| Nền trước chỉnh sửa | ĐẠT · [32/32 bài desktop](work/unslop-review-d470_f3h/baseline-tests.log) trong 21,790 giây |
| Hồi quy sau chỉnh sửa | ĐẠT · [137/137 bài liên quan](work/unslop-review-d470_f3h/final-tests.log) trong 71,334 giây. Bộ này rộng hơn lượt nền, gồm Qt, CSV, phát lại, truy vấn theo phiên và xuất báo cáo |
| Bố cục Qt ngoài màn hình | ĐẠT · 216 lượt ở mỗi mức [100%](work/unslop-review-d470_f3h/geom-100.json), [125%](work/unslop-review-d470_f3h/geom-125.json), [150%](work/unslop-review-d470_f3h/geom-150.json). Cả 648 lượt đều giữ đúng cỡ cửa sổ, không cuộn ngang toàn trang và không thiếu bề rộng chữ trên nút đang hiện theo QFontMetrics |
| Bảng có dữ liệu và giải thích | ĐẠT · [Kết quả Qt](work/unslop-review-d470_f3h/after/check.log) với tệp thử. Cửa sổ 1366 × 768 hiện 5 dòng CSV. Lịch sử 1000 × 680, chữ 16 px hiện cả nguồn, nhãn, điểm và chất lượng. Một lần mở giải thích mất 127 ms. RSS đỉnh của lượt này 412,68 MiB |
| Trình khởi chạy trên X11 | ĐẠT · [Một lần mở với kho trống](work/unslop-review-d470_f3h/x11.log), 27 lượt điều hướng qua 9 trang, hai chủ đề, đóng dịch vụ và các luồng do ứng dụng tạo. Không bắt đầu giám sát |
| Mô hình | ĐẠT · Hai SHA-256 sau khi thử trùng [mốc trước sửa](work/desktop-20261216/hashes-A) và giá trị ở bảng bàn giao. Không huấn luyện hay thay tệp |
| Phạm vi còn lại | BỊ CHẶN kiểm tra Windows và ổ D: trên máy này. CHƯA KIỂM THỬ thu vật lý, tải kéo dài và kho vận hành cá nhân. Chờ dữ liệu độc lập |

**Phạm vi đo.** Mỗi mức tỉ lệ Qt có hai chủ đề, thanh bên mở và thu gọn, chín trang và sáu cấu hình. Các cấu hình gồm 1000 × 680 với chữ 12, 14, 16 px, 1366 × 768 với 14 px, 1920 × 1080 với 16 px và 1918 × 920 với 14 px. Mức RSS lớn nhất trong ba lượt là 434,96 MiB. Bảng nhiều cột vẫn có thể cuộn bên trong. Kiểm tra hình học dùng kho trống, ảnh có dữ liệu được chụp ở lượt khác.

Màn hình X11 là 1918 × 959, cửa sổ 1908 × 888. Từ khi bắt đầu phép đo tới khi dịch vụ và giao diện sẵn sàng mất 6,587 giây. Trung vị điều hướng 59,8 ms với bộ hẹn giờ kiểm tra mỗi 60 ms. RSS đỉnh 426,49 MiB, CPU tiến trình 10,137 giây trong 10,919 giây có cả khởi động và chụp ảnh. SQLite lúc sẵn sàng 233.472 byte. Lượt ngắn này chưa đủ để đánh giá tải vận hành dài hạn hoặc tổng dung lượng triển khai.

Lệnh chạy lại nhóm kiểm thử sau khi tạo thư mục tạm riêng dưới `work/` và đóng các phiên thử dùng chung thư mục đó

```bash
QT_QPA_PLATFORM=offscreen TMPDIR="$PWD/work/server-temp" OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 \
  .venv/bin/python -B -m unittest -v \
  tests.test_desktop_inspection tests.test_desktop_journeys tests.test_desktop_monitor \
  tests.test_desktop_reports tests.test_desktop_review tests.test_results_layout \
  tests.test_monitoring_layout tests.test_network_ui tests.test_ui_roundtrip.RoundTrip.test_qt \
  tests.test_wifi_mode tests.test_wifi_networks tests.test_file_preview tests.test_csv_roundtrip \
  tests.test_csv_formats tests.test_network_reports tests.test_multilayer_api
```

## Đợt nâng cấp trước ngày 16/12/2026 · Mốc `1f55f0b`

**ĐẠT** [188/188 bài sau tích hợp](work/desktop-20261216/acceptance.log) trong 103,065 giây, không bỏ qua, mã thoát 0. [Lượt nền cùng checkout](work/desktop-20261216/before.log) đạt 156/156 trong 65,900 giây. Các kết quả ghi bên dưới mục này thuộc đợt kiểm tra trước.

Đã kiểm tra Qt ngoài màn hình trên cả hai chủ đề, 648 lượt hình học và 12 lượt riêng ba tab mô hình. [Kali X11](work/desktop-20261216/x11-delivery.log) chạy trình khởi chạy thật với kho riêng, đo 27 lần điều hướng rồi dọn tài nguyên. Đã dùng mô hình gốc cho CSV và dữ liệu ngoại tuyến thử, kiểm tra TreeSHAP, Replay, giao diện web dùng chung API và đọc lại báo cáo. [Bảng chín trang, đối chiếu A–I, phép đo, ảnh và SHA-256](DESKTOP_HANDOVER.md) nêu chi tiết. Các trường hợp dùng đối tượng giả chỉ kiểm tra phần mềm.

**BỊ CHẶN** kiểm chứng Windows, thiết bị Live và dữ liệu độc lập. **CHƯA KIỂM THỬ** tải vận hành kéo dài hoặc mọi tổ hợp bằng chứng thật. Chờ dữ liệu độc lập.

## Mốc kiểm tra trước nâng cấp desktop

**Ngày 16/12/2026 · 156/156 kiểm thử đạt · 0 lỗi · 0 bỏ qua · 115,091 giây · mã thoát 0.** Đây là kết quả chạy bộ kiểm thử phần mềm trong môi trường dưới đây. Không có phép đo độ chính xác phát hiện trên mạng thật.

Kali GNU/Linux Rolling 2026.3, Python 3.13.18, TShark và Dumpcap 4.6.6, FastAPI 0.168.0, LightGBM 4.7.0, scikit-learn 1.9.1, pandas 3.1.2, NumPy 2.5.5, PySide6 Essentials 6.12.1, Chromium 150.0.7871.181, ReportLab 4.5.1 và XlsxWriter 3.3.6. Các thử nghiệm HTTP chạy trên loopback với SQLite và kho tệp riêng trong `work/`. Không thu lưu lượng thật, đổi chế độ thiết bị, gửi gói ra mạng hay tải dataset.

✅ Đã triển khai và kiểm thử đạt trong phạm vi ghi ở cột kết quả. ⚠️ Đã triển khai, còn thiếu kiểm chứng hoặc có giới hạn nêu rõ. ❌ Chưa hoàn thành hạng mục tương ứng. Kết quả trên fixture không thay thế kiểm chứng trên thiết bị hay dataset độc lập.

## Phân tích file trên Desktop và Web

Bản trước đợt nâng cấp này có 124 ca đạt trong 84,282 giây. Bộ hiện tại bổ sung 32 ca và mở rộng một số ca hồi quy. Hai lần chạy có tải hệ thống và số ca khác nhau nên không dùng thời gian này để so hiệu năng. Nhật ký từng ca ở [suite-delivery.log](work/file-audit/suite-delivery.log) trong máy kiểm thử. Xem [hợp đồng nhập tệp và danh sách thay đổi](FILE_ANALYSIS.md).

| Yêu cầu | Trạng thái | Kết quả kiểm thử | Vấn đề còn tồn tại |
|---|---|---|---|
| AWID 2 có hoặc không tiêu đề | ✅ | Bốn kết hợp 154/155 cột, giữ dòng dữ liệu đầu tiên. Cặp tên trùng chuẩn 150/153 hợp lệ. Đổi vị trí, thêm hậu tố hoặc thiếu bằng chứng ở hai dòng đầu bị từ chối. | Tệp không tiêu đề quá ngắn cần tiêu đề chuẩn. |
| CSV 67/68 và cột phụ | ✅ | Sắp lại tên theo artifact, nhận `class` giữa bảng, liệt kê cột phụ, từ chối thiếu tên, trùng tên, xung đột và thiếu tiêu đề. Hai hướng truyền gợi ý cũ sai bằng API vẫn tự nhận diện được. | Phải giữ chính xác tên kỹ thuật. |
| CSV TShark | ✅ | Xuất trường kỹ thuật từ Radiotap bằng TShark thật và đối chiếu với phân tích PCAP. Thử ánh xạ một phần, cờ, bit, nhiều RSSI, dòng 2 tham chiếu khung 5. Bảng bảy cột Wireshark bị chặn. | Chỉ chấp nhận trường và cách biểu diễn đã biết. |
| Kiểu dữ liệu và thiếu thông tin | ✅ | Thử ô trống, `?`, 0, 1/67, 0/67, Boolean, hex, tràn float32, RSSI sai, độ dài thu vượt độ dài khung, UTF-8 lỗi và nhãn lạ. So bộ đệm float32 với bộ tiền xử lý cũ qua nhiều lô. | Điểm lớp chưa hiệu chỉnh. |
| Tệp và công cụ | ✅ | Kiểm tra tên viết hoa, đuôi kép, ZIP, CAP và định dạng ngoài danh sách. Thử sai chữ ký hai chiều, PCAP bị cắt, nhị phân giả CSV, 105, 127, Ethernet và PCAPNG nhiều interface. | TShark 4.6.6 chạy thật. Thiếu công cụ được thử bằng đường dẫn không tồn tại. Lỗi phiên bản và trường dùng mô phỏng bước kiểm tra công cụ. |
| Xem trước không sinh dữ liệu nghiệp vụ | ✅ | So Dashboard trước và sau. Kiểm tra số phiên, phát hiện, cảnh báo, báo cáo, hàng đợi và chặn gọi hàm dự đoán. Bảng hiển thị đúng thứ tự 67 tên. Từ chối bản sao thay đổi cùng kích thước, mã hết hạn và mã dùng lại. | Chất lượng tối đa 128 bản ghi đầu. Lỗi ở sau vẫn có thể làm phiên thất bại. |
| Hủy và khôi phục | ✅ | Hủy HTTP lúc tải và lúc kiểm tra, hủy sau khi đã ghi lô đầu, lỗi dòng 522, đổi tệp, khôi phục kho sau gián đoạn. Vector và chi tiết tạm bị loại bỏ, cảnh báo tạm mất hiệu lực. Chạy lại với tệp khác thành công. | Lịch sử có thể lưu trạng thái thất bại hoặc đã hủy của công việc đã bắt đầu. |
| Độ chính xác và cảnh báo | ✅ | Đổi hoặc bỏ nhãn, đảo cột, giữ nguyên vector, điểm và số sự kiện. Kiểm tra mẫu số 1/2 và 2/3, không có nhãn, có nhãn nhưng không mẫu hợp lệ, ma trận và FP/FN. | Các phép thử nhãn kiểm tra cách tính, không đo năng lực thực địa. |
| Web | ✅ | Chromium thật, chọn nhiều tệp, kéo thả, thay nguồn, tệp trên 32 MiB, hủy, đổi trang, hộp 67 dòng, bốn lớp, hai giao diện sáng tối, chín mục điều hướng và vòng nhập lại. Kiểm tra bố cục ở 390 và 1024 px. | Bộ lọc chọn tệp do trình duyệt và hệ điều hành quyết định. |
| Desktop | ✅ | Qt offscreen và API thật. Hộp chọn, kéo thả, lỗi đuôi, thay nguồn, bảng đặc trưng, dự đoán, phân trang và xuất nhập lại. Hủy khi đã tải 1.835.008 byte của tệp 268 MB, lúc chờ TShark và sau xem trước. Cả ba không còn bản tạm hoặc phiên mới. Kiểm tra bố cục ở 1024 và 1360 px. | Chưa thử cửa sổ Windows và các mức DPI khác nhau trên thiết bị thật. |
| Live, Replay, lịch sử, báo cáo, khóa phiên | ✅ | Hai luồng byte Dumpcap ngoại tuyến tạo đúng hai phiên Live và hai bản ghi khi yêu cầu lưu, không sinh Offline. Replay, TreeSHAP, xóa, PDF/CSV/XLSX đều chạy lại. Cùng fixture CCMP, tải trực tiếp và xem trước rồi bắt đầu bằng TK cho cùng dự đoán Wi-Fi. | Phép thử Live thay nguồn phần cứng. Khóa phiên giới hạn ở Linux. |
| CSV lớn, cấu hình và hạn mức | ✅ | Thử giới hạn 1 MiB qua Content-Length và luồng không khai báo dung lượng. Capture vẫn 64 MiB. Thử CSV 268 MB qua FastAPI, LightGBM và SQLite, xem số đo dưới đây. | Khả năng nén vector và tải máy quyết định dung lượng và thời gian thực tế. |
| Bộ Test và năm tệp demo gốc | ⚠️ | Không tìm thấy `WiFi_Sentinel_Test_23.zip`, `AWID2_Demo_5000.zip` hoặc bản AWID Test gốc khoảng 268 MB. | Chưa đối chiếu Normal, Flooding, Injection, Impersonation và Mixed từ bộ ZIP. Không suy ra độ chính xác từ dữ liệu tạo cho kiểm thử. |
| Windows và Live trên adapter | ⚠️ | Logic dùng chung đã chạy trên Kali. Không có Windows/Npcap hoặc phiên phần cứng được cấp phép trong lần thử này. | Cần kiểm chứng riêng trên thiết bị đích. |

### Đối chiếu trước và sau

Chạy mã trước nâng cấp từ bản sao cục bộ và mã sau nâng cấp với cùng tệp, cấu hình và artifact. So từng vector little-endian float32, mặt nạ NaN, thứ tự dòng nguồn, trạng thái, số đặc trưng có giá trị, nhãn dự đoán, điểm cao nhất, điểm cả bốn lớp và thay đổi sự kiện. Bỏ ID ngẫu nhiên, thời điểm máy thực thi và thời gian xử lý. Số dòng dưới đây chỉ đếm mẫu đưa đến nhánh AWID.

| Nguồn | Mẫu Wi-Fi | Phân loại ở cả hai lần | Sự kiện | So sánh |
|---|---:|---|---:|---|
| CSV 67 đặc trưng có sẵn trong máy | 444 | 444 Normal | 0 | Khớp |
| CSV kiểm thử cửa sổ cảnh báo | 12 | 10 Flooding, 1 Normal, 1 thiếu dữ liệu | 1 | Khớp lớp, mức trung bình, thành viên dòng 2–11 |
| IEEE 802.11 thuần | 1 | 1 Normal | 0 | Khớp |
| Radiotap | 1 | 1 Flooding | 0 | Khớp |
| Ethernet | 0 | Không gọi AWID | 0 | Khớp |
| PCAPNG hỗn hợp 8 gói | 1 | 1 Normal | 0 | Khớp |
| Hai lô AWID 155 cột tổng hợp để đo tải | 1.024 | 1.024 Normal | 0 | Khớp |

Kết quả Radiotap là đầu ra mô hình trên fixture. Không có căn cứ để tuyên bố một cuộc tấn công. Các bản đối chứng chỉ chứa băm, số đếm và chỉ số dòng, nằm trong `work/file-audit/`. Băm SHA-256 của bản tổng hợp sáu nguồn đầu bằng `8d482f9116cd6dbab45a60d8c38dfccd7f226491e0ac1b0faf097ce65e0d6479` ở cả hai lần. Hai lô AWID có băm tổng hợp `fade6a2ebdeae048abaaf6a060de73205455a50bbddd9740ce535524c5a60834`.

| Thành phần giữ nguyên | SHA-256 |
|---|---|
| `wifi_ids_lgbm.pkl` | `462369cc62294de2f5687d6f69a35328d474c3df2593972e85c9dc07a94f5ffd` |
| `model_features.pkl` | `757dfd451c0ec105ad5fa55315c968dcce3970a961d18bf48a091f571fdd6dc1` |
| Thứ tự 67 tên đầu vào | `cfb239b253f54dac412d38adaa9865cbfc6e4a559b098c24006236fd264806c6` |
| `awid2_schema.json` | `2a87f10d908e2b903f561ba3dc90f4836741b1b0f492f57cc40ea3c1d969fb49` |

Ngưỡng mặc định khi thử gồm tối thiểu 1 giá trị, điểm thấp dưới 0,60 và chính sách Wi-Fi `wifi-triage-v2` dùng mức điểm 0,80, độ phủ 0,20 và ít nhất 3 mẫu. CSV dùng cửa sổ 100 dòng, khoảng cách 300 dòng. Capture dùng 10 giây và 30 giây. Không sửa ngưỡng để khớp kết quả.

### Dung lượng, gián đoạn và chạy lại

Tệp tổng hợp riêng có 530.561 dòng AWID 155 cột, 268.000.128 byte, SHA-256 `eb12dfdb70f143bac5233af365ac6ca66cfa4f13a2bdb2b83b7eb11714d1df8a`. Bản chạy cuối tải và kiểm tra 128 dòng đầu trong 12,136 giây, tổng dòng lúc đó chưa xác định. Toàn bộ quy trình từ gửi tệp đến trạng thái hoàn tất mất 294,274 giây, trong đó xử lý phiên mất 281,036 giây. Đã phân loại đủ 530.561 mẫu, giữ 20.000 hàng chi tiết, SQLite chính 26.181.632 byte. RSS đỉnh đo bằng `ru_maxrss` của tiến trình Python gồm cả client và backend là 251.600 KiB. Không còn bản tạm khi hoàn tất. Xóa phiên thành công và không có tệp chờ dọn. Một lượt chạy trước mất 269,882 giây. Máy cũng chạy kiểm thử khác, nên đây là số đo chức năng tại máy này. Tệp chứa các mẫu lặp dễ nén, chỉ dùng để thử tải, đã được xóa sau kiểm tra.

Hai lượt đầu bị ngắt bởi tín hiệu kết thúc tiến trình. Thử mở lại một kho bị ngắt cho kết quả phiên thất bại, 0 hàng chi tiết và không còn tệp tạm. Phát hiện và sửa một tình huống đọc trạng thái lưu trữ giữa thao tác xóa tệp và nhả giữ chỗ. Sửa phép thử vượt dung lượng để chờ phản hồi sớm 413 qua `Expect: 100-continue` và thử riêng luồng chưa biết trước kích thước. Lần chạy cuối đã kiểm tra lại các trường hợp trên.

### Các nhóm kiểm thử đã chạy

| Module trong `tests/` | Đạt | Nội dung chính |
|---|---:|---|
| `test_csv_formats` | 17/17 | Phân loại, header, giá trị, lô, dữ liệu lỗi, TShark, tính nhất quán |
| `test_file_preview` | 10/10 | Kiểm tra chỉ đọc, chữ ký, SHA-256, hết hạn, hủy, hạn mức, nhãn và chế độ |
| `test_csv_roundtrip`, `test_awid_presence` | 13/13 | Nhập lại, giữ giá trị và NaN, phân loại, tiền xử lý, CLI |
| `test_multilayer_api`, `test_session_key` | 15/15 | Live qua nguồn thử, Replay, API, TK, lưu trữ và tương quan |
| `test_network_core`, `test_network_ai`, `test_network_parity`, `test_wifi_audit` | 35/35 | Giao thức, luồng, DNS, quy tắc, AI, TShark và bảo mật |
| `test_network_reports`, `test_results_layout` | 24/24 | Báo cáo, lịch sử, hiển thị và thao tác dữ liệu |
| `test_network_ui`, `test_ui_roundtrip`, `test_monitoring_layout` | 19/19 | Qt, Chromium, cả hai giao diện sáng tối, hủy và xuất nhập |
| `test_wifi_mode`, `test_wifi_networks` | 23/23 | Chế độ, chẩn đoán, bộ chọn, bản ghi và xóa đồng bộ |

## Bảng kiểm toàn hệ thống

| Yêu cầu | Trạng thái | Kết quả kiểm thử | Vấn đề còn tồn tại |
|---|---|---|---|
| Giữ AWID 2, mapping, thứ tự, 4 lớp và 67 đầu vào | ✅ | Nạp LightGBM thật. Kiểm tra schema, giá trị thiếu, trường lặp, Radiotap, đầu vào thô và có header. SHA-256 hai artifact không đổi. | Phạm vi học của AWID 2 vẫn giữ nguyên. |
| Phân tích PCAP → CSV → tiền xử lý → AI | ✅ | PCAP raw 1 và 4 khung, Radiotap 1 khung, PCAPNG 8 gói gồm 1 mẫu AWID. Từng vector, vị trí NaN, nhãn, trạng thái, số đặc trưng, điểm và 4 điểm lớp trùng nhau. Xuất lần hai giống từng byte. | Giữ cùng mô hình và ngưỡng. Chỉ đối chiếu hàng Wi-Fi. |
| CSV AWID 154/155 cột và CSV có tên đặc trưng | ✅ | Nhập 205 hàng có nhãn, dữ liệu hex và giá trị thiếu. Chạy 517 hàng qua hai lô khi lịch sử chỉ giữ 2 dòng. Tính và so sánh lại cả 517 bộ điểm. | CSV dữ liệu 67 cột không mang nhãn chuẩn, địa chỉ, thời gian nguồn hoặc quan hệ DNS. |
| Hai loại CSV, bảo toàn kiểu số và đơn vị | ✅ | Đúng thứ tự header artifact, UTF-8, CRLF, dấu phẩy, `?`, số float32 tối đa 9 chữ số có nghĩa. Kiểm tra thêm ma trận 201 × 67. CSV báo cáo BOM bị bộ nhập AI từ chối. | Phần mềm bảng tính có thể tự sửa số khi lưu lại. |
| Từ chối CSV không đủ hoặc không thể nhập lại | ✅ | Sai checksum, thiếu vector hoặc phiên Ethernet trả 409. Vượt trần nhập lại trả 413. Không còn tệp dở dang. Xuất lại được sau khởi động lại. | Phiên trước migration cần tệp nguồn. Mặc định CSV tối đa 32 MiB. |
| Đối chiếu độc lập cặp PCAP/CSV AWID của nhà phát hành | ❌ | Không tìm thấy cặp dữ liệu chuẩn có thể đối chiếu từng khung. | Luồng nhập lại kiểm tra tính nhất quán trong ứng dụng, chưa xác nhận độc lập toàn bộ mapping. |
| Tự nhận diện, Chỉ Wi-Fi, Chỉ mạng, kết hợp | ✅ | Đọc Ethernet, IEEE 802.11, Radiotap, PCAPNG hai interface. Ethernet bị từ chối ở Chỉ Wi-Fi, hỗn hợp ở Chỉ mạng không có hàng AWID. Beacon hợp lệ không cần IP. | Chế độ raw vẫn yêu cầu trường AWID hợp lệ. |
| Xác thực đầu vào và hủy tác vụ | ✅ | Thử sai magic, khối bị cắt, đường dẫn vượt thư mục, khối bí mật PCAPNG, hàng CSV lỗi, dừng Replay giữa chừng và khởi động lại khi phiên dang dở. | Không bao phủ mọi biến thể định dạng của mọi nhà sản xuất. |
| IPv4, IPv6, địa chỉ hai đầu, MAC, cổng TCP/UDP, cờ và thời gian | ✅ | So từng gói với TShark và kiểm tra đủ 8 cờ, lỗi TCP, IPv6 UDP, ICMP chứa header TCP. | Trường tùy chọn phụ thuộc phiên bản và vị trí thu. |
| DHCP, ICMPv6, HTTP, TLS, QUIC, SSH, NTP, SSDP và giao thức khác | ⚠️ | Có danh sách trường cho phép và protocol stack theo TShark. Đã thử TLS trên khung giải mã Wi-Fi. | Chưa có PCAP đối chứng riêng cho mọi giao thức và link type. SSH/SSDP chủ yếu nhận diện theo stack. |
| Thống kê phiên và phân biệt giao thức chính với số đếm theo lớp | ✅ | 7 gói, 464 byte, 0,6 giây. Kiểm tra tốc độ, IPv4/IPv6, bộ đếm lớp, hướng theo CIDR, cổng, timeline gộp khoảng và bảo toàn tổng. | CIDR chưa khai báo cho hướng không xác định. |
| Luồng hai chiều, timeout, IAT, cờ, tỷ lệ, thành công/thất bại | ✅ | Kiểm tra 3 cuộc trao đổi với TShark, bắt tay hoàn tất, RST, thiếu chiều, tách VLAN/interface, tái sử dụng tuple và giới hạn bộ nhớ. | Một số luồng chỉ xuất khi hết hạn hoặc kết thúc phiên. |
| DNS, mDNS, loại bản ghi, lỗi, TTL, thời gian và giao dịch | ✅ | Ghép đúng 1 cặp A trong PCAP. Thử ID trùng khác cổng/luồng, hết hạn, retry, phản hồi trùng/mâu thuẫn, nhiều câu hỏi, mDNS và độ chính xác mốc thời gian. | Trường hợp nhiều thông điệp bị làm phẳng được đánh dấu mơ hồ. Không ghép suy đoán. |
| Biểu đồ lưu lượng, giao thức, DNS và top đối tượng | ✅ | Thử với thống kê phiên thật từ fixture trên hai giao diện, chuyển bảng và lọc 2 hàng DNS còn 1 phản hồi. | Tập ít gói có thể chỉ có 1 khoảng thời gian. |
| Dấu hiệu ARP spoofing | ✅ | Thử đổi MAC, gateway, gratuitous ARP, reply, chống trùng và tách phạm vi. | Baseline theo phiên, interface và VLAN. Cần đối chiếu DHCP hoặc failover. |
| Dấu hiệu SYN flood | ✅ | Thử cả bắt tay hợp lệ, thiếu ACK, truyền lại SYN và thời gian chờ. | Chưa hiệu chỉnh ngưỡng theo mạng thật. |
| Dấu hiệu DNS spoofing | ✅ | Thử server ngoài danh sách, phản hồi mâu thuẫn, trùng ID và thay đổi kiểu CDN. | IP hoặc TTL thay đổi riêng lẻ không chứng minh giả mạo. |
| Dấu hiệu DNS tunneling | ✅ | Thử nhãn dài, entropy, số tên riêng biệt, TXT và bằng chứng kết hợp theo cửa sổ. | Hậu tố dùng hai nhãn cuối. Có thể gộp nhầm miền nhiều cấp. |
| Quy tắc bổ sung và cấu hình | ✅ | 13 quy tắc tổng cộng. Thử nhiều cổng, RST, ICMP, UDP, DNS, dung lượng, giao thức ít gặp, cooldown, ghi và từ chối cấu hình sai. | Mức tin cậy định tính, chưa có FPR thực địa. |
| Hồ sơ thiết bị, baseline và topology thụ động | ✅ | Fixture Ethernet có 3 nguồn và 6 loại liên kết quan sát được. Phép thử riêng 6 gói qua 2 khoảng cho baseline 176 bit/s và khoảng mới nhất 800 bit/s. | Bảng liên kết thể hiện đầu mút quan sát được. Không nhận dạng chủ sở hữu, vị trí vật lý hoặc theo dõi qua nhiều phiên. |
| Hybrid Detection và bằng chứng nhiều tầng | ✅ | Replay hỗn hợp tạo sự kiện rule và thống kê, gom nhóm trong phiên. Kiểm thử Wi-Fi/Rule trùng MAC, khác interface, VLAN hoặc quá 30 giây. Không hợp nhất điểm. | Chưa xác minh phát hiện ba nguồn đồng thời trên mạng thật. |
| Bảo mật Wi-Fi, Personal/Enterprise, AKM, cipher, PMF | ✅ | Beacon thật từ fixture có PSK, CCMP-128 và PMF tùy chọn. Thử thêm Open, dấu hiệu WEP, WPA/TKIP, WPA2, SAE, chuyển tiếp, OWE, GCMP và 802.1X trên trường kiểm thử. | Thông tin quảng bá chưa xác nhận bộ mã đã thương lượng. |
| TK Linux, phạm vi AP–thiết bị và không lộ khóa | ✅ | Dùng khóa ngẫu nhiên trong bộ nhớ cho fixture CCMP. Kiểm tra profile 0700, memfd 0600, mã dùng một lần, hết hạn, lỗi nhập và không thấy khóa hay mã trong SQLite, summary, CSV. | Không bảo đảm xóa mọi bản sao trong bộ nhớ trình duyệt, Python, swap hoặc crash dump. |
| Độ phủ giải mã, DPI, thiếu dữ liệu, khóa sai, TLS | ✅ | Đúng TK đọc thêm 2/2 khung bảo vệ thuộc phạm vi, nhận DNS và TLS. Trạm khác bị loại khỏi lượt có khóa. Sai hoặc thiếu TK không tạo truy vấn mới. Ma trận AWID 4 × 67 không đổi. Không trích nội dung TLS. | Kiểm thử CCMP tạo ngoại tuyến, không phải phiên vô tuyến thực địa. |
| WPA2/WPA3 và khả năng dùng khóa trên thiết bị thật | ⚠️ | Từ chối kiểu mật khẩu, có ca SAE và kiểm tra không có dữ liệu. | Cần capture và TK đã cấp quyền của thiết bị thật. Không hỗ trợ giải mã WPA3 chỉ bằng mật khẩu. |
| TK tạm trên Windows | ❌ | Cơ chế hiện tại yêu cầu Linux, memfd và /proc. Trên nền tảng khác API từ chối. | Chưa có kênh cấp khóa riêng tương đương đã kiểm chứng trên Windows. |
| Network AI training, inference, đánh giá, checksum và TreeSHAP | ✅ | Huấn luyện mô hình thử trong thư mục tạm. Thử chia nhóm, tránh trùng, thiếu/sai dữ liệu, lớp và schema, kiểm tra artifact, suy luận, đóng góp và sửa đổi tệp. | Chỉ kiểm tra quy trình. Không dùng chỉ số của fixture làm chất lượng mô hình. |
| Mô hình mạng đã huấn luyện và đánh giá thực tế | ❌ | Trạng thái thực tế `untrained`. Không tạo artifact vận hành hoặc gán nhãn tự động. | Cần dữ liệu được cấp phép, nhãn thật, tối thiểu ba nhóm độc lập có đủ lớp sau khử trùng. |
| TreeSHAP Wi-Fi và lịch sử sau mở lại | ✅ | Đối chiếu giải thích theo lô và từng hàng. Sau khởi động lại truy xuất được SSID, khung Management, TreeSHAP và chi tiết báo cáo. | Cần còn vector và đúng checksum mô hình để tính lại. |
| Đánh giá độc lập AWID Test | ❌ | Không có cache kiểm thử. Kiểm tra API trả 409 có giải thích khi thiếu cache. | Cần tập giữ lại và nguồn gốc độc lập. Hình và metadata có sẵn chỉ là lịch sử huấn luyện. |
| Replay thực qua API | ✅ | Đăng ký, xác minh SHA-256, phát lại PCAPNG bằng thời gian nguồn, dừng, dọn dữ liệu tạm, xuất và xóa. | Không truyền gói ra mạng. |
| Live Managed và raw qua luồng byte ngoại tuyến | ✅ | Mô phỏng xác minh thiết bị và tiến trình nguồn. Dùng trình đọc Dumpcap, hàng đợi, tệp lô 2 gói, TShark thật, SQLite và lưu bản Replay. Kiểm tra từ chối thiếu ủy quyền. | Không đo mất gói kernel. Phân tích stream, RTT, retransmission của TShark có thể bị ngắt giữa lô Live. |
| Kali Live, AR9271 và chuyển Managed/Monitor | ⚠️ | Kiểm thử trình chọn Wi-Fi, trạng thái, khôi phục và helper bằng dữ liệu mô phỏng. UI, Offline, Replay chạy trên Kali. | Chưa đổi chế độ USB hay thu trên phần cứng thật. |
| Windows/Npcap, Ethernet, VMnet, WSL/Hyper-V, loopback | ⚠️ | Có đường xử lý adapter Dumpcap và chẩn đoán Npcap, tách yêu cầu raw và Managed. | Không có Windows, Npcap và adapter tương ứng trong lần chạy này. |
| Desktop PySide6, web, sidebar, bảng và Light/Dark | ✅ | Mở 9 trang cả hai giao diện. Chromium ở 1.024 và 390 px, Qt ở 1.024 và 1.360 px. Thử đổi màu, điều hướng, chọn nhiều tệp, chọn phiên, bộ lọc, phân trang, xuất và nhập lại CSV qua API thật. | Chromium headless, Qt offscreen. Thay hộp chọn đường dẫn lưu Qt bằng đường dẫn tạm. |
| Dialog, popup, resize, trạng thái trống/lỗi | ⚠️ | Kiểm tra popup khung, bảng Live/Replay, chọn hàng và hủy xóa, tiến trình, dialog DNS, xuất CSV, xử lý thiếu khóa và mô hình. Có ảnh kiểm tra thêm ở 768 và 1.360 px. | Chưa thử mọi hộp thoại của hệ điều hành, DPI Windows, nhiều màn hình và toàn bộ tổ hợp kích thước. |
| Cảnh báo Wi-Fi, rule, lọc và rà soát | ✅ | Thử cụm tự động từ 5 hàng qua AI thật, tạo thủ công, chặn trùng, investigating → resolved → open, lọc DNS/rule/thống kê và bằng chứng. | Vòng đời rà soát thủ công thuộc hồ sơ Wi-Fi. Sự kiện mạng là ảnh chụp bằng chứng của phiên. |
| Lịch sử và xóa đồng bộ | ✅ | Đổi tên, chọn nhiều trang, hủy, xóa các phiên còn lại trong kho thử riêng. Kiểm tra cascade, không còn bản ghi mồ côi, bảo vệ file gốc, nguồn dùng chung và rollback. | Tệp đã tải ra ngoài kho do người dùng quản lý. |
| Xóa ngay sau khi tải | ✅ | Tái hiện lỗi 409, sửa chờ đóng tệp có giới hạn. Thử cả tệp đang tải vẫn được bảo vệ và tệp vừa đóng cho phép xóa. | Nếu sau 250 ms còn tải, thao tác xóa bị chặn để bảo vệ dữ liệu. |
| Migration SQLite và phục hồi | ✅ | Nâng cấp bản sao v4 sang v5. Trước và sau đều 6 phiên, 3.554 dự đoán, 1 báo cáo, `quick_check=ok`, 0 lỗi khóa ngoại. Có thử trạng thái gián đoạn. | Kho gốc không bị sửa trong kiểm thử. Dữ liệu thiếu từ phiên cũ không thể tái tạo bằng migration. |
| PDF, CSV báo cáo và XLSX | ✅ | Kiểm tra tải qua HTTP, nội dung PDF bằng pdftotext, DNS-01, NXDOMAIN, giới hạn và bằng chứng. Kiểm tra ZIP/XML Excel, nhiều sheet, định dạng, bộ lọc, chống công thức và không lặp sự kiện Wi-Fi. | Chưa nghiệm thu bản in và Excel desktop trên Windows. PDF giới hạn bằng chứng mẫu. |
| Dung lượng và phân trang | ✅ | Thử ngoại tuyến 16.100 gói, tổng 1.067.200 byte, giữ 12.000 hàng gói. Trang từ offset 11.999 trả đúng hàng cuối rồi xóa sạch phiên. | Chưa có benchmark ở tải thực tế liên tục hoặc sát giới hạn 64 MiB. |
| Đối chiếu với Wireshark/TShark | ✅ | 5 ca đối chiếu TShark 4.6.6 trên cùng fixture. Kiểm tra địa chỉ, ports, flags, độ dài, epoch, tốc độ, phân bố, DNS, ARP, cuộc trao đổi và nhiều interface. | Chưa thao tác GUI Wireshark. Tham khảo bộ lọc ở DEMO_GUIDE. |
| Rà mã, dependency và tài liệu | ✅ | `pip check`, Ruff nhóm F và `git diff --check` đạt. So AST 352 hàm từ 13 dòng trong 82 tệp Python của backend, desktop, training, không thấy thân hàm trùng hoàn toàn. Không thêm dependency hay script chuyển đổi. | So AST không phát hiện mọi trường hợp logic tương đương. |

## Số liệu đối chứng và giới hạn diễn giải

Cùng fixture Ethernet, giao thức chính có TCP 3, DNS 2, UDP 1 và ARP 1. Đếm theo lớp có 5 IPv4, 1 IPv6, 3 TCP, 3 UDP, 2 DNS và 1 ARP. Hai gói DNS đồng thời thuộc UDP nên tổng theo lớp có thể lớn hơn 7. Một cuộc trao đổi TCP có 180 byte, hai cuộc trao đổi UDP có 158 và 66 byte. ARP nằm ngoài các luồng IP. Cặp DNS A có ID 0x0209, độ trễ 100 ms và TTL 300 giây. Các phép đo dựa trên `frame.len` và thời gian gốc.

Phép thử dung lượng lặp lại 2.300 lần các bản ghi của fixture Ethernet trong một tệp 1.324.824 byte. Đo được 20,246 giây từ gửi tệp đến trạng thái hoàn tất, RSS đỉnh tiến trình Python 224.528 KiB, không gồm tiến trình con TShark. Thử đồng thời với bộ hồi quy. Đây là kiểm tra giới hạn lưu, không phải tốc độ Live hoặc chất lượng phát hiện. Các timestamp lặp không đại diện mạng vận hành.

## Chạy lại

Từ thư mục gốc trên Kali, sau khi đã cài môi trường và TShark.

```bash
mkdir -p work/checks
export TMPDIR="$PWD/work/checks" TEMP="$PWD/work/checks" TMP="$PWD/work/checks"
export QT_QPA_PLATFORM=offscreen OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 MKL_NUM_THREADS=2 NUMEXPR_NUM_THREADS=2
.venv/bin/python -B -m unittest discover -s tests -v
.venv/bin/python -B -m unittest tests.test_csv_formats tests.test_file_preview -v
.venv/bin/python -B -m unittest tests.test_csv_roundtrip tests.test_ui_roundtrip -v
.venv/bin/python -B -m unittest tests.test_network_parity tests.test_session_key -v
.venv/bin/python -B -m pip check
git diff --check
```

Ca trình duyệt cần Chromium có sandbox chạy dưới tài khoản thường. Fixture CCMP dùng `cryptography` của môi trường thử hoặc Python hệ thống. Dùng `pdftotext` để kiểm tra câu chữ PDF. Qt offscreen có thể ghi thông báo plugin không hỗ trợ một số thao tác cửa sổ. Kiểm tra dòng `skipped` khi chạy lại trên máy khác.

Nhật ký nâng cấp Phân tích file ở [nhật ký 156 ca](work/file-audit/suite-delivery.log), [thử tải](work/file-audit/large-release.log), [hủy trên Qt](work/file-audit/desktop-cancel.log) và [kiểm thử Chromium](work/file-audit/web-final.log). Ảnh kiểm tra gồm [cửa sổ Qt](work/file-audit/qt-ready-1024.png), [web sáng](work/file-audit/web-preview-light.png) và [bảng đặc trưng trên màn hình hẹp](work/file-audit/web-details-mobile.png). Nhật ký các đợt kiểm thử trước nằm trong `work/checks/final.log`, `work/checks/volume.log`, `work/ui-browser.log` và `work/ui-qt.log`. Ảnh nằm trong `work/ui-*.png`. Thư mục này được bỏ qua bởi Git. Xem thêm [quy trình demo](DEMO_GUIDE.md), [các thay đổi](CHANGELOG.md) và [tiêu chí chọn dữ liệu](AI_MODEL_GUIDE.md).
