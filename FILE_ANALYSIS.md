# Phân tích tệp có sẵn

## Thao tác

Trên desktop, trang **Phân tích tệp** chia thành **Chọn dữ liệu → Kiểm tra tương thích → Đọc kết quả**. Có thể chọn nhiều tệp. Đọc lý do từ chối của từng tệp, kiểm tra số tệp hợp lệ trên nút bắt đầu và xem nhánh phân tích trước khi chạy. Sau khi hoàn tất, chọn một dòng rồi mở **Giải thích dự đoán**. Esc đưa về dòng vừa xem. Nút **Lưu ý** trong phần kết quả mở nội dung đối chiếu và giới hạn của phiên. Với bản ghi kết hợp, **Khung Wi-Fi** và **Lưu lượng mạng** cùng mở dữ liệu của phiên này. Khi có nhãn, liên kết trong ma trận **Sai số AI** lọc đồng thời nhãn thật và dự đoán. Bộ lọc **AI đánh dấu** bao gồm ba lớp bất thường và có thể giao với nhóm điểm thấp.

Từ hộp thoại có TreeSHAP, chọn **Đưa mẫu vào báo cáo**. Một bản tóm tắt chỉ kèm tối đa một ví dụ đúng phiên. CSV báo cáo chỉ dùng để đọc. CSV dữ liệu phân tích chứa đúng 75 cột theo thứ tự mô hình, có thể nhập lại khi còn vector hợp lệ.

Trong **Phân tích tệp**, chọn hoặc kéo thả tệp, xem **Kiểm tra tương thích**, mở **Chi tiết kiểm tra và lưu ý** để xem phạm vi đã đọc hoặc **Bảng đặc trưng** để đối chiếu trường đầu vào rồi bấm **Bắt đầu phân tích**. Nhấn **Hủy tác vụ** hoặc đổi lựa chọn để bỏ lần kiểm tra cũ. Desktop và web dùng chung API, mô hình và kho kết quả của dịch vụ đang chạy.

| Trạng thái | Cách đọc và xử lý |
|---|---|
| Tương thích | Đã xác minh được cấu trúc và cách đọc. Xem tên định dạng và nhánh phân tích. Ethernet có thể dùng nhánh mạng dù không có đầu vào AWID. |
| Tương thích một phần | Có nguồn 802.11 đã xác minh nhưng thiếu một số trường, hoặc chưa thấy mẫu Wi-Fi trong phần đầu bản ghi hỗn hợp. Các trường chưa quan sát được giữ ở trạng thái thiếu. |
| Không đủ thông tin | Chưa thể xác định bố cục, thiếu bằng chứng Wi-Fi hoặc công cụ đọc. Bổ sung tiêu đề chuẩn, dùng capture gốc hoặc kiểm tra TShark theo thông báo. |
| Không tương thích | Sai chữ ký, cấu trúc, tên cột, giá trị, nhãn hoặc chế độ. Chọn bản gốc đúng định dạng và kiểm tra dòng hoặc trường được báo. |

Chỉ hai trạng thái đầu cho phép bắt đầu. Với nhiều tệp, cần xử lý tệp không hợp lệ trước khi chạy. Mỗi tệp hợp lệ tạo một phiên riêng. Thao tác này dành cho dữ liệu người dùng chủ động mở. Live suy luận trong phiên và Replay đọc bản ghi theo thời gian nguồn. Dừng Live không tự mở thêm phiên ngoại tuyến.

## Định dạng và bằng chứng nhận diện

Chỉ nhận phần mở rộng cuối là `.csv`, `.pcap` hoặc `.pcapng`, không phân biệt hoa thường. Bộ chọn tệp web dùng thuộc tính `accept`. Hộp thoại của hệ điều hành có thể cho phép chọn tệp khác, nên giao diện và API đều kiểm tra lại. Không nhận trực tiếp ZIP, RAR, 7z, CAP, TXT, bảng tính, JSON, PDF hay tên như `mau.csv.exe`. Chỉ giải nén bộ dữ liệu đã được phép vào thư mục riêng trước khi chọn.

| Dữ liệu | Điều kiện nhận |
|---|---|
| AWID 2 nguyên bản | 154 trường, hoặc 155 với nhãn cuối. Nếu có tiêu đề, khớp nguyên văn và đúng vị trí trong [lược đồ AWID](backend/app/core/data/awid2_schema.json). Tên `wlan.qos.buf_state_indicated` lặp ở cột 150 và 153, đếm từ 1. Không thêm hậu tố để phân biệt. |
| AWID 2 thiếu tiêu đề | Kiểm tra hai dòng đầu theo vị trí và giữ cả hai làm dữ liệu. Cần độ dài khung và số byte thu hợp lý, loại và phân loại khung hoặc mã kết hợp nhất quán, cùng độ dài Radiotap hợp lý hoặc MAC Wi-Fi đúng dạng. Nếu không đủ căn cứ, dùng tiêu đề chuẩn. Kiểm tra độ rộng, giá trị và nhãn tiếp tục trên các dòng sau. |
| CSV đã chuẩn bị | Cần đủ 75 tên trong `model_features.pkl`. Có thể đảo vị trí và thêm một cột `class` ở bất kỳ vị trí nào. Cột phụ không xung đột được liệt kê và bỏ qua. Thiếu tên sẽ hiện danh sách cụ thể. Từ chối cột trùng, nguồn kỹ thuật cạnh tranh với `feat_N` và 75/76 cột không tiêu đề. |
| CSV Wireshark/TShark | Cần tiêu đề trường kỹ thuật được ánh xạ, gồm trường WLAN hoặc Radiotap. Có thể chỉ ánh xạ được một phần. Nếu có `frame.protocols`, ngăn xếp phải thể hiện WLAN hoặc Radiotap. Một dòng chỉ có độ dài chung cần bằng chứng lớp Wi-Fi. Bảng `No., Time, Source, Destination, Protocol, Length, Info` không đủ. |
| PCAP, PCAPNG | Chữ ký phải khớp đuôi. Kiểm tra cấu trúc, interface, kiểu liên kết, trường và phiên bản TShark. Link type 105 nhận IEEE 802.11 thuần, 127 có Radiotap. Chỉ các khung đủ điều kiện mới vào AWID. **Tự nhận diện** tách các lớp trong bản ghi hỗn hợp. **Chỉ Wi-Fi** từ chối bản ghi có liên kết ngoài Wi-Fi. **Chỉ phân tích mạng** không dùng AWID. |

### Quy ước CSV

- UTF-8 có hoặc không BOM, dấu phẩy, một bản ghi trên một dòng, số thập phân dùng dấu chấm. Đặt trường chứa dấu phẩy trong dấu ngoặc kép theo quy tắc CSV. Không bỏ qua dòng trống hoặc bản ghi hỏng.
- Dùng ô trống hoặc `?` cho dữ liệu thiếu. Số 0 là giá trị quan sát được. Từ chối vô cực, số tràn, lỗi kiểu và giá trị lặp không thể quy về một số theo quy tắc gốc. Với cờ phù hợp có thể dùng `True`, `False`, 1 hoặc 0. Số hex có tiền tố `0x`.
- CSV đã chuẩn bị chứa số biểu diễn được dưới dạng float32. Với dữ liệu kỹ thuật, giữ nguyên đơn vị của bộ tách trường, gồm byte, MHz, Mb/s và dBm. Dùng lại phép tách bit khả năng, quy tắc TPC cũ, cờ Radiotap lặp và RSSI mạnh nhất trong cùng khung. Không suy diễn từ tên tệp, IP hoặc cột Info. Bộ đọc không thể phát hiện mọi trường hợp người xuất tự đổi đơn vị mà vẫn giữ tên và giá trị có vẻ hợp lệ.
- `class` nhận Normal, Flooding, Impersonation, Injection hoặc các ID tương ứng 0, 1, 2, 3. Không phân biệt hoa thường ở giá trị nhãn. Cột nhãn được tách trước suy luận. Khi đã khai báo nhãn, giá trị trống hoặc nhãn lạ là lỗi.
- Chọn **CSV dữ liệu phân tích** khi cần nhập lại. **CSV báo cáo** dùng để đọc thống kê. Xem [giới hạn khi nhập lại](AI_MODEL_GUIDE.md#phân-biệt-các-loại-csv).

## Xem trước và xử lý

1. Giao diện tạo UUID và gửi một lần nội dung nhị phân tới `POST /api/analysis/preview/{uuid}?filename=...&analysis_mode=auto`. Backend giữ một bản tạm do dịch vụ sở hữu. Tên người dùng không được dùng làm đường dẫn đích.
2. Backend tính SHA-256 của toàn bộ tệp. Với capture, bộ đọc kiểm tra cấu trúc toàn tệp và đếm số gói. Chất lượng được đo trên tối đa 128 dòng dữ liệu hoặc khung đầu, có thể ít hơn khi đạt giới hạn byte của lô CSV. Tổng số dòng CSV chưa biết được trả về bằng `null`. Các số mẫu và tỷ lệ của phần xem trước không được ngoại suy cho toàn tệp.
3. Bước này không dự đoán, không dùng khóa phiên, không tạo bản ghi nghiệp vụ, không chạy chính sách cảnh báo. `DELETE /api/analysis/preview/{uuid}` hủy cả khi đang tải hoặc đang kiểm tra. Tệp không hợp lệ được bỏ ngay. Tối đa 16 lượt chờ, mỗi lượt hợp lệ còn hiệu lực 15 phút. Dịch vụ quét hết hạn mỗi 30 giây.
4. `POST /api/analysis/preview/{uuid}/start` dùng mã một lần, đối chiếu SHA-256 và chuyển bản tạm cho hàng đợi. Worker kiểm tra lại trước khi đọc và kiểm tra thông tin tệp khi kết thúc. Desktop so kích thước, thời điểm sửa và định danh tệp. Web yêu cầu trình duyệt đọc lại phần cuối của đối tượng File. Bản được phân tích luôn là bản đã tải và kiểm tra trên dịch vụ. Nếu cần dùng nội dung mới, hãy chọn lại tệp.
5. Dịch vụ tiếp tục hỗ trợ `POST /api/analyze/csv` và `POST /api/analyze/pcap`. Hai API cũ gửi trực tiếp vào hàng đợi. HTTP 202 xác nhận tiếp nhận. Xem trạng thái cuối của công việc để biết kết quả. Tham số cũ `csv_layout` không ép được bộ đọc bỏ qua kiểm tra.
6. Khi hủy hoặc lỗi muộn, phiên có trạng thái hủy hoặc thất bại, các hàng và vector tạm bị loại bỏ, cảnh báo tạm mất hiệu lực. Tệp gốc ngoài kho ứng dụng được giữ nguyên.

| Giới hạn mặc định | Mức áp dụng |
|---|---|
| CSV | 384 MiB mỗi tệp, 512 MiB tổng kho tạm. `WIFI_SENTINEL_CSV_MIB` nhận số nguyên 1–512 trước khi mở ứng dụng. |
| Capture | 64 MiB mỗi lần tải, 500 MiB tổng kho capture. |
| Lô phân tích | Tối đa 512 mẫu hoặc 8 MiB, mỗi dòng CSV tối đa 256 KiB. Bộ đọc CSV chuẩn của Python còn có giới hạn riêng cho một trường. Tối đa 10 triệu bản ghi. |
| Kết quả | Mặc định lưu 20.000 hàng chi tiết đầu mỗi phiên. Thống kê và quy tắc tiếp tục trên các lô sau. Khối vector float32 được lưu nén độc lập, trong hạn mức SQLite 200 MiB kể cả WAL/SHM và tối đa 80 MiB cho tệp chính. Kho báo cáo 100 MiB. |

Một tệp nằm dưới giới hạn đầu vào vẫn có thể chạm hạn mức kết quả nếu khó nén, sinh nhiều sự kiện hoặc kho đã gần đầy. Không có bảo đảm mọi tệp 384 MiB đều vừa kho. Xóa có chọn lọc các phiên thử nghiệm đã xác định hoặc dùng kho demo riêng. Không chỉnh tay SQLite để vượt hạn mức.

## Đọc kết quả

- **Ánh xạ** đếm vị trí có nguồn hợp lệ trong lược đồ 75 đặc trưng. **Độ phủ** bằng tổng ô có dữ liệu chia cho số mẫu Wi-Fi đã kiểm tra nhân 75. **Có / 75** là số giá trị thực có trên từng mẫu. Trạng thái phân biệt cột không có, giá trị thiếu, trường không áp dụng khi xác định được và trường chưa rõ nguyên nhân.
- Một giá trị đã đủ cho phép suy luận theo mô hình hiện có. Mẫu 0/75 được đánh dấu thiếu dữ liệu. Độ phủ thấp và điểm lớp chưa hiệu chỉnh đều cần đối chiếu thêm. Không kết luận mạng an toàn hoặc bị xâm nhập từ một dự đoán đơn lẻ.
- **Accuracy** bằng số đúng chia số có nhãn và có dự đoán, kể cả dự đoán điểm thấp. Hiển thị riêng số bị loại. Không có mẫu hợp lệ thì không hiển thị Accuracy. Ma trận dùng hàng là nhãn thật và cột là nhãn dự đoán. FP từng lớp là tổng cột trừ đường chéo, FN là tổng hàng trừ đường chéo. FP/FN gộp chỉ xét nhầm lẫn giữa Normal và ba lớp bất thường.
- Macro F1 trung bình bốn lớp theo quy ước cũ, chỉ số lớp không có mẫu số được quy về 0 khi lấy trung bình. Weighted F1 dùng số mẫu thật mỗi lớp làm trọng số. Tổng mẫu bất thường và số sự kiện sau khi gom là hai số riêng. CSV dùng cửa sổ theo dòng, capture dùng thời gian nguồn. TreeSHAP giải thích đầu ra trên thang log-odds của mô hình.

## Tệp thay đổi trong đợt nâng cấp Phân tích file

| Nhóm | Tệp |
|---|---|
| Tạo mới | `backend/app/core/file_preview.py`, `backend/app/services/previews.py`, `tests/test_csv_formats.py`, `tests/test_file_preview.py`, `FILE_ANALYSIS.md` |
| Backend ở `backend/app/` | `config.py`, `server_config.py`, `main.py`, `api/guard.py`, `core/analysis_errors.py`, `core/analysis_types.py`, `core/csv_analysis.py`, `core/file_analysis.py`, `core/multilayer.py`, `services/evidence.py`, `services/jobs.py`, `services/storage.py` |
| Web ở `backend/app/static/` | `design.css`, `js/api.js`, `js/app.js`, `js/records.js`, `js/views/analysis.js`, `js/views/upload.js`, `js/views/live.js`. Thay đổi trong Live chỉ đồng bộ lời gọi hàm tải bản ghi Replay dùng chung. |
| Desktop ở `desktop/` | `api.py`, `design.py`, `inspection.py`, `presentation.py` |
| Kiểm thử ở `tests/` | `test_csv_roundtrip.py`, `test_multilayer_api.py`, `test_network_ui.py`, `test_ui_roundtrip.py` |
| Tài liệu cập nhật | `README.md`, `HUONG_DAN_CHAY.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `DEMO_GUIDE.md`, `TESTING_REPORT.md` |

Xem [biên bản kiểm thử](TESTING_REPORT.md) và [kịch bản trình diễn](DEMO_GUIDE.md). Không thay trọng số, tệp đặc trưng, lược đồ AWID, ngưỡng hay chính sách gom cảnh báo.
