# Hai mô hình phát hiện xâm nhập

## Phạm vi

Mô hình Wi-Fi dùng LightGBM AWID 2, 67 đặc trưng theo thứ tự đã lưu và bốn lớp Normal, Flooding, Impersonation, Injection. Các tệp ở gốc `saved_models/` và lược đồ AWID được giữ nguyên. Xem [hướng dẫn chạy](HUONG_DAN_CHAY.md) để đánh giá lại khi có tập kiểm tra phù hợp.

Mô hình mạng phân loại có giám sát từng **luồng đã đóng**. Chưa có tập luồng được phép sử dụng kèm nhãn độc lập trong dự án. Trạng thái mặc định là `untrained`. Không có lớp hoặc chỉ số đánh giá thực địa để công bố. Bộ kiểm thử dùng dữ liệu tạm để kiểm tra kỹ thuật, xóa mô hình thử nghiệm sau khi chạy. Quy tắc và thống kê vẫn hoạt động khi chưa có mô hình hoặc phát hiện lỗi nạp.

## Phân biệt các loại CSV

| Loại tệp | Sử dụng |
|---|---|
| CSV dữ liệu phân tích | Vào **Báo cáo**, chọn phiên có mẫu Wi-Fi, chọn định dạng này và tạo tệp. Mở lại bằng **Phân tích file** để suy luận AWID 2 với đúng vector đã tính. |
| CSV báo cáo | Dành cho đọc thống kê, điều tra và bảng tính. Các nhóm có tiêu đề riêng. Không đưa các dòng dự đoán trở lại mô hình. |
| CSV huấn luyện luồng | Do lệnh export phía dưới tạo, dùng độc lập với AWID. Phải gán nhãn theo thông tin đã xác minh trước khi huấn luyện. |

CSV dữ liệu phân tích dùng UTF-8, dấu phẩy, một tiêu đề đúng thứ tự 67 tên đặc trưng, số float32 ghi bằng tối đa 9 chữ số có nghĩa, `?` cho giá trị thiếu. Không thêm nhãn, mã luồng, nội dung gói, khóa hay kết quả dự đoán. Với phiên kết hợp chỉ các hàng Wi-Fi hợp lệ được xuất. Các khối vector lưu riêng với bảng lịch sử chi tiết nên giới hạn hiển thị không cắt ngắn tệp. Nếu phiên cũ thiếu vector, khác lược đồ hoặc vượt giới hạn tải CSV của backend, cần phân tích lại nguồn phù hợp. Không ghi tệp dở dang.

Để kiểm tra, đối chiếu số mẫu Wi-Fi, thứ tự các lớp, điểm từng lớp và tổng phân bố trước và sau nhập. Giữ nguyên phiên bản mô hình và ngưỡng. Tệp đặc trưng không khôi phục PCAP, dòng nguồn, nhãn tham chiếu, địa chỉ hoặc toàn bộ phân tích mạng. Không lưu lại qua Excel trước khi kiểm tra vì phần mềm có thể đổi dấu phân cách và độ chính xác số.

## Chọn dữ liệu

| Nguồn nghiên cứu | Nhãn và khả năng đối chiếu | Hạn chế cần xử lý |
|---|---|---|
| [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | PCAP, luồng đã gán nhãn, lịch theo ngày. Có các kịch bản DoS, quét cổng và tấn công web. | Ưu tiên trích lại từ PCAP. Đối chiếu nhãn với [nghiên cứu của Engelen và cộng sự](https://intrusion-detection.distrinet-research.be/WTMC2021/tools_datasets.html) về sai lệch trong tạo luồng và gán nhãn. Một số lớp chỉ xuất hiện trong một khoảng thu. |
| [CSE-CIC-IDS2018](https://registry.opendata.aws/cse-cic-ids2018/) | Bảy kịch bản, lưu lượng, log máy và 80 đặc trưng CICFlowMeter. | Hướng luồng, timeout, đơn vị thời gian và phần byte được đếm cần đối chứng. Kiểm soát việc cùng kịch bản lọt vào nhiều tập. |
| [UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset) | PCAP, bảng sự kiện, chín họ tấn công. Có thể ghép lại theo thời gian và điểm cuối. | Dữ liệu phòng thí nghiệm. Các trường Argus/Bro không tương đương trực tiếp với đặc trưng hiện tại. UNSW cho phép nghiên cứu học thuật kèm yêu cầu trích dẫn, cần kiểm tra riêng nếu dùng ngoài phạm vi này. |
| [CIC-Bell-DNS-EXF-2021](https://www.unb.ca/cic/datasets/dns-exf-2021.html) | DNS bình thường và các lần truyền dữ liệu qua DNS, có lịch gán nhãn. Thích hợp kiểm tra quy tắc DNS ngoại tuyến. | Nhiều đặc trưng tính theo miền hoặc cần nguồn bên ngoài. Nhãn DNS cần ghép lại trước khi dùng cho mô hình luồng. Không suy ra khả năng phát hiện giả mạo DNS từ bộ này. |

[CIC yêu cầu trích dẫn bộ dữ liệu và công trình tương ứng](https://www.unb.ca/cic/datasets/index.html). Đọc điều khoản của bản phát hành cụ thể, lưu nguồn, giấy phép và phiên bản với nghiên cứu. CLI chỉ ghi nhận khai báo của người vận hành. CLI không tải dữ liệu và không tự xác nhận giấy phép.

Ưu tiên PCAP có quyền sử dụng cùng nhãn được xác minh. Chạy lại đúng bộ trích xuất của ứng dụng, ghép bản ghi tham chiếu theo giao thức, hai cặp IP/cổng, chiều truyền và khoảng thời gian đã chuẩn hóa. Kiểm tra VLAN, NAT, múi giờ, sai số đồng hồ và nhiều kết nối dùng lại cùng bộ địa chỉ. Loại kết quả ghép mơ hồ. Thiếu nhãn hoặc thiếu cảnh báo đều không đủ để gán lớp bình thường. Không dùng dự đoán của hệ thống làm nhãn chuẩn.

## Tạo CSV gắn nhãn

Với backend đang chạy, lấy mã các phiên hoàn tất từ `GET /api/analysis/jobs`. Dùng Python trong môi trường của dự án ở thư mục gốc. Lệnh dưới đây đọc API loopback theo trang và ghi tệp mới bên trong dự án. Thay các mã phiên bằng UUID thực.

```bash
python -m training.network export UUID_1 UUID_2 UUID_3 --output data/flows.csv --port 8000
```

Tệp chỉ gồm luồng còn trong giới hạn lưu của ứng dụng. So sánh số hàng với tổng luồng mỗi phiên trước khi lấy mẫu. Chỉ dùng phiên có đủ độ phủ và cùng cấu hình timeout. Trường `job_id` và `flow_id` dùng cho đối chiếu trong giao diện. Tệp loại bỏ IP, MAC, cổng và thời gian tuyệt đối. Để trống `label` cho tới khi có nhãn độc lập. Giữ nguyên dữ liệu số và JSON, tránh để phần mềm bảng tính tự đổi kiểu.

- `group` mặc định là mã băm tệp nguồn, hoặc mã phiên nếu thiếu mã băm. Gộp các phân đoạn cùng ngày, cùng phiên gốc hoặc cùng kịch bản vào một nhóm khi phù hợp. Đặt `flow_id` duy nhất trong từng nhóm nếu gộp nhiều phiên.
- Nếu khai báo cột `partition`, điền `train`, `validation`, `test`. Các hàng cùng nhóm phải có cùng giá trị. Nên chốt trước nhóm kiểm tra theo thời gian hoặc địa điểm độc lập. Nếu bỏ cột này, CLI xáo trộn nhóm với seed 1729, dành khoảng 20% số nhóm mỗi bên cho validation và test.
- CSV UTF-8 cần ít nhất ba nhóm và từ 2 đến 32 nhãn. Mỗi tập phải có tất cả nhãn sau khử trùng. Nếu một họ tấn công chỉ có trong một ngày, cần thu thêm nhóm độc lập hoặc định nghĩa lại bài toán và ghi rõ phạm vi. Không chia ngẫu nhiên từng dòng để vượt qua điều kiện.
- `flow_id`, `group`, `label` và các trường luồng trong `backend/app/core/network_ai.py::FLOW_COLUMNS` là bắt buộc. Cột `schema_checksum` được kiểm tra khi có. `flags` là đối tượng JSON đếm từng cờ TCP. Các cột khác bị bỏ qua. CSV CICFlowMeter nguyên bản cần chuẩn hóa và kiểm chứng trước.
- Giới hạn mỗi lần chạy là 500.000 luồng, 512 MiB CSV không nén. Huấn luyện cần RAM cho ma trận, chỉ mục kiểm tra trùng và các cây. Khi phải lấy mẫu, giữ nguyên ranh giới nhóm và công bố phân bố trước và sau lấy mẫu.

## Xác thực và huấn luyện

Điền thông tin nguồn và quyền sử dụng đã kiểm tra. Thay `Normal` bằng đúng tên lớp lành tính của CSV.

```bash
python -m training.network data/flows.csv --dataset "Tên và phiên bản" --source "Nguồn tham chiếu" --license "Điều khoản và trích dẫn" --normal-label Normal --validate-only
python -m training.network data/flows.csv --dataset "Tên và phiên bản" --source "Nguồn tham chiếu" --license "Điều khoản và trích dẫn" --normal-label Normal
```

Kiểm tra số lượng nhãn, số hàng thiếu, SHA-256, nhóm và số dòng bị loại ở bước đầu. Cùng nhóm và mã luồng nhưng khác nhãn hoặc đặc trưng sẽ dừng tác vụ. Các vector float32 giống hệt giữa các tập chỉ được giữ ở tập đầu tiên theo thứ tự train, validation, test. Việc này cũng có thể loại nhiều luồng ngắn hợp lệ. Báo cáo số lượng bị loại, kiểm tra thiên lệch chọn mẫu và ghi lại nguồn gốc từng nhóm. Không có kiểm tra tự động nào đảm bảo các kịch bản gần giống nhau hoàn toàn độc lập.

Cùng một hàm tạo 32 đặc trưng cho huấn luyện và suy luận. Hướng thuận bắt đầu từ bên gửi đầu tiên quan sát được. Đơn vị gồm byte khung, giây, số gói, tốc độ theo giây và tỷ số. Độ lệch chuẩn dùng mẫu số tổng số quan sát. Khoảng nghỉ dài hơn một giây được tính là idle. Tách giao thức thành bốn biến chỉ báo. IAT, tốc độ hoặc tỷ số không xác định dùng NaN theo cơ chế gốc của LightGBM. Giá trị âm, vô hạn hoặc bộ đếm không hợp lệ bị từ chối. Không đưa danh tính thiết bị, địa chỉ, thời gian tuyệt đối, tên miền hay nhãn vào vector.

LightGBM tận dụng thư viện hiện có, nhận giá trị thiếu và hỗ trợ TreeSHAP trực tiếp. XGBoost cần thêm thư viện. Random Forest là phương án so sánh khi có dữ liệu thật. Isolation Forest cần baseline lành tính đại diện và ngưỡng hiệu chỉnh độc lập. Chưa đo ưu thế thực nghiệm giữa các thuật toán. Huấn luyện dùng hai luồng CPU, trọng số nghịch tần suất lớp trên tập train, thử 7, 15 và 31 lá, tối đa 150 vòng, dừng sớm theo log loss sau 12 vòng không cải thiện. Chọn cấu hình theo macro F1 trên validation. Tập test chỉ dùng đánh giá mô hình đã chọn.

## Đọc kết quả và triển khai

Sau khi huấn luyện và đánh giá thành công, chương trình xuất `saved_models/network/<version>/` gồm `model.txt`, `feature_schema.json`, `training_meta.json` và `evaluation.json`, sau đó thay nguyên tử `current.json` chứa phiên bản cùng mã băm từng tệp. Sao lưu con trỏ hiện tại nếu cần quay lại phiên bản trước. Khởi động lại dịch vụ sau khi thay phiên bản. Chỉ cấp quyền ghi cho người quản lý mô hình. SHA-256 giúp phát hiện sự thay đổi so với con trỏ, không xác thực được nguồn khi cả con trỏ lẫn tệp cùng bị thay. Backend không nhận đường dẫn mô hình từ API và không dùng pickle cho nhánh mạng.

Mở `GET /api/network/model`. Trạng thái `ready` cho biết đã kiểm tra tệp, thứ tự đặc trưng, lược đồ và lớp. `invalid` báo lỗi nạp hoặc suy luận. Mô hình bỏ qua luồng thiếu dữ liệu cốt lõi hoặc giao thức chưa xuất hiện trong tập huấn luyện. Không xem luồng bị bỏ qua là bình thường.

- Ma trận nhầm lẫn có hàng là nhãn thật và cột là dự đoán, theo `classes`. Lớp lành tính đứng đầu. Accuracy, balanced accuracy, macro và weighted F1 phản ánh phân lớp nhiều lớp. Xem thêm chỉ số và số mẫu từng lớp.
- Precision, recall, F1, FPR và FNR ở cấp ngoài cùng gộp mọi lớp bất thường. Precision không xác định khi không dự đoán bất thường. ROC-AUC và average precision dùng điểm xếp hạng bằng 1 trừ điểm lớp lành tính. Đây là điểm chưa hiệu chuẩn.
- `feature_importance` là tổng gain. Với luồng bị gắn cờ, [TreeSHAP gốc của LightGBM](https://lightgbm.readthedocs.io/en/latest/pythonapi/lightgbm.LGBMModel.html) trả năm đóng góp có trị tuyệt đối lớn nhất cho lớp được chọn. Cộng mốc kỳ vọng, các đóng góp và phần còn lại để khôi phục điểm thô. Đóng góp không chứng minh quan hệ nhân quả.
- Benchmark đo suy luận đã khởi động, lô tối đa 256 luồng, loại trừ trích xuất và TreeSHAP. Phân biệt thời gian trung bình mỗi luồng với p95 mỗi lô. Báo cáo kích thước ma trận, tệp, đỉnh cấp phát Python của lô đầu và trên Linux có thêm RSS đỉnh của toàn tiến trình huấn luyện. Không quy RSS toàn tiến trình cho riêng mô hình.

Trước khi dùng cho vận hành, so sánh tỷ lệ dữ liệu thiếu, hướng luồng, loại liên kết, phân bố lớp, các đặc trưng chính và FPR trên một nhóm phiên mới có nhãn. Đánh giá lại khi thay đổi điểm thu, kiểu đóng gói hoặc thời gian chờ. Dữ liệu đánh giá luôn gắn với một phiên bản và phạm vi lấy mẫu.
