# Dùng WiFi Sentinel AI trên máy tính

Nhấp đúp **WiFi Sentinel AI** trên Desktop. Nếu chưa có biểu tượng, xem [cách tạo lối tắt](INSTALL_WINDOWS.md#dùng-bản-hiện-tại) hoặc mở `start.bat` trong thư mục gốc dự án. Chờ thanh trên cùng hiện **Ứng dụng sẵn sàng** và **AI sẵn sàng**.

## Lần đầu dùng

[Xem 4 bước bằng hình ảnh](HUONG_DAN_NHANH.png)

1. Tại **Tổng quan**, bấm **Thử với file mẫu**. Ứng dụng chọn sẵn một file Wi-Fi đã ghi, có đáp án cho từng dòng. Bạn chưa cần thiết bị thu Wi-Fi.
2. Bấm **Bắt đầu phân tích**. Đọc ô **2. Đọc kết quả** để biết AI đoán đúng bao nhiêu dòng. Lần thử được lưu với tên bắt đầu bằng **Mẫu AWID** và được tính vào số liệu lịch sử.
3. Bấm **Xem dòng bị bỏ sót**. So cột **Nhãn gốc** với **AI dự đoán**. Nếu file ghi **Flooding** (gửi gói dồn dập) mà AI đoán **Bình thường**, cột **Đối chiếu** sẽ ghi **Bỏ sót**.
4. Nhấp đúp một dòng. Đọc **Đọc nhanh** trước. Chỉ mở **Giải thích AI** khi cần xem chi tiết cách AI tính điểm.

File mẫu được chọn để có cả dự đoán đúng và sai. Kết quả chỉ mô tả file này. Mở ứng dụng hoặc chạy file mẫu không tự thu dữ liệu từ Wi-Fi hiện tại. Nút thử chỉ xuất hiện khi có `work/demo-offline/02-Doi-chieu/06-nhan-goc.csv`.

## Điều hướng và hiển thị

- Sidebar có tám trang và trạng thái đang chọn. **Thu gọn** giữ lại icon; rê chuột để xem tên.
- **Ctrl+K** tìm trang; **Ctrl+R** hoặc nút làm mới đọc lại trang hiện tại. Nút mặt trời đổi sáng/tối.
- **Cài đặt → Giao diện** chỉnh cỡ chữ12–16px; Ctrl+= / Ctrl+− điều chỉnh nhanh. Dark Mode là mặc định của runtime mới. Lựa chọn giao diện được lưu trong `runtime/desktop-appearance.json` trên D:.
- Bố cục chuyển các khối sang một cột khi hẹp, KPI sang hai cột. Kéo rộng cửa sổ hoặc cuộn dọc để đọc thêm. Kích thước tối thiểu1000×680; có tính Windows DPI.
- Nền/chữ/vùng chọn/hộp thoại chọn và lưu file đồng bộ theo theme. Thư mục mặc định của hộp mở file là `work/`, thư mục xuất là `work/exports/` trên D:.
- Dữ liệu được làm mới nền mà giữ vị trí đang đọc, dòng đã chọn và vị trí cuộn bảng. Thanh chờ chỉ xuất hiện khi yêu cầu lâu hơn150ms và có vùng cố định, tránh đẩy nội dung lên xuống. Không cần tắt tự làm mới để đọc kết quả.

## Phân tích một file

1. Chọn **Phân tích file → Chọn file từ máy**, hoặc kéo thả một file CSV/PCAP/PCAPNG vào vùng tải. Kéo thả chỉ chọn file, chưa tự phân tích.
2. PCAP/PCAPNG phải chứa khung Wi-Fi 802.11 tương thích. Với CSV, chọn **CSV AWID 2 · 154 hoặc 155 cột** hoặc **CSV đã chuẩn bị · 75 cột đầu vào** theo cấu trúc file. Bảng tính thông thường không dùng được.
3. Bấm **Bắt đầu phân tích**. Thanh chờ không có phần trăm khi chưa biết tổng; nút **Hủy tác vụ** chỉ bật khi có tác vụ chờ/chạy.
4. Xem **2. Đọc kết quả**. Dòng lớn đầu tiên cho biết AI thấy dấu hiệu gì. Bên dưới là số dòng hoặc khung liên quan. Với nhiều nhóm, mỗi nhóm có một dòng riêng. Bấm nút gợi ý rồi nhấp đúp một dòng để xem giải thích.
5. Ô **Đánh giá kết quả dự đoán** hiển thị tổng số mẫu, số dự đoán đúng, số dự đoán sai và độ chính xác trên file này. Chỉ các mẫu có cả nhãn gốc và dự đoán mới được tính vào độ chính xác. Nếu chỉ đánh giá được một phần, ô này ghi thêm số mẫu đủ điều kiện. File không có nhãn gốc sẽ ẩn ô đánh giá, tab **Sai số AI** và bộ lọc đúng sai.
6. Mở **Các lần phân tích** để xem lại hoặc xóa phiên qua xác nhận. Mã lỗi nằm ở **Thông tin kỹ thuật**.

| Hiển thị | Cách hiểu |
|---|---|
| AI chưa thấy dấu hiệu bất thường | AI xếp các mẫu đã phân loại vào nhóm bình thường. Chưa đủ để kết luận mạng an toàn. |
| Có dấu hiệu gửi gói dồn dập (Flooding) | AI nhận diện mẫu giống lưu lượng gửi liên tiếp. Cần kiểm tra thời điểm, số gói và ảnh hưởng thực tế. |
| Có dấu hiệu giả mạo danh tính (Impersonation) | AI nghi ngờ một thiết bị dùng thông tin nhận dạng của thiết bị khác. |
| Có dấu hiệu chèn gói tin (Injection) | AI nghi ngờ có gói tin được đưa vào mạng hoặc phát lại trái phép. |
| AI bỏ sót | Đáp án trong file đánh dấu mẫu tấn công nhưng AI xếp vào nhóm bình thường. |
| Thông tin đầu vào còn hạn chế | Có dòng/gói chỉ đọc được một thông tin; score cao vẫn cần kiểm tra dữ liệu |
| Cần kiểm tra chất lượng dữ liệu | Có điểm thấp hoặc mẫu thiếu thông tin; đọc các lưu ý |
| Chưa đủ dữ liệu để nhận định | Không có mẫu đủ dữ liệu để phân loại; không được hiểu là bình thường |
| Đang xử lý / Đã hủy / Không hoàn tất | Kết quả tạm chưa đại diện cho toàn bộ file |

**Thiếu dữ liệu** đếm những dòng AI chưa thể phân loại. Cột **Chất lượng** cho biết có đủ dữ liệu và điểm AI có thấp hay không. Cột **Đối chiếu** ghi **Đúng**, **Bỏ sót**, **Báo nhầm** hoặc **Nhầm nhóm** khi so được với nhãn gốc. Điểm AI có thể cao ngay cả khi AI đoán sai.

Giao diện dùng tên gọn **Giả mạo / Chèn gói**, bỏ tiền tố “Cụm dự đoán…” ở cảnh báo tự động. Rê chuột để xem tên chuyên môn **Giả mạo danh tính (Impersonation)** / **Chèn gói tin (Packet Injection)** và định nghĩa đầy đủ. Trang **Mô hình AI** liệt kê bốn nhóm trên một dòng. Mã dữ liệu nội bộ/CSV vẫn là `impersonation` và `injection`, class ID2/3 không đổi.

File mẫu đã có trên D:, không cần tải thêm:

- `work/awid-test-search/files/AWID-CLS-R-Tst-demo-1000.csv`:1.000 dòng từ bản AWID Test mirror,250 dòng nhãn gốc mỗi nhóm; dành cho demo, không phải lưu lượng mạng độc lập. Bản đầy đủ vượt giới hạn upload32MiB, dùng CLI chunked.
- `work/offline-samples/wpa2linkuppassphraseiswireshark.pcap`:16 frame; `Network_Join_Nokia_Mobile.pcap`:1.180 frame. Không có nhãn đối chứng để tính accuracy.
- `wpa-Induction.pcap` được giữ làm ví dụ capture bị từ chối ở frame21, không phải demo thành công.

## Kiểm tra một dự đoán và bằng chứng Wi-Fi

1. Sau khi phân tích xong file có nhãn như **06 – Tổng hợp 4 nhóm**, cuộn xuống dưới bốn ô thống kê. Bấm **Sai số AI** cạnh **Chi tiết kết quả**. [Xem vị trí được khoanh vàng](VI_TRI_SAI_SO_AI.png). Bảng cho biết AI hay nhầm nhóm nào. Đọc theo hàng nhãn gốc và cột dự đoán. FP là Normal bị xếp vào một nhóm tấn công. FN là chiều ngược lại. Nhầm giữa hai nhóm tấn công vẫn là sai đa lớp.
2. Trong **Chi tiết kết quả**, chọn điều kiện, nhãn thật, nhãn AI rồi **Lọc mẫu**. Có thể chọn **Flooding → Normal**. Các bộ lọc này được áp dụng trước khi phân trang trên phần còn lưu. Ô tìm trong bảng chỉ lọc trang hiện tại.
3. Nhấp đúp vào dòng hoặc chọn **Vì sao AI chọn kết quả này?**. Mở **Giải thích AI** để chuyển lớp và Top 5/10/20. Thanh trái giảm điểm thô, thanh phải tăng điểm thô. Nền cộng đủ 75 đóng góp mới bằng điểm thô. Tab **Thiếu** phân biệt trường vắng và số 0. Bốn điểm AI chưa hiệu chỉnh. Có thể mở lại từ **Lịch sử kết quả** khi dữ liệu đầu vào còn trong bộ nhớ.
4. Chọn **Xem gói tin và điểm phát Wi-Fi** ở thẻ kết quả. Tìm theo tên trường, loại khung hoặc địa chỉ rồi bấm **Xem**. Trong bảng khung, nhấp đúp và mở tab **Khung 802.11**. Cuộn ngang hoặc kéo rộng tiêu đề để đọc các trường dài. Số dòng CSV không thay thế số frame của bản ghi.
5. Chuyển danh sách sang **Điểm truy cập** hoặc **Địa chỉ thiết bị**. Tab **Biểu đồ** đổi giữa loại khung, kênh, RSSI, lưu lượng, nhãn và cảnh báo AI. Không suy số máy đang kết nối từ MAC.
6. Vào **Mô hình AI → Chi tiết đầu vào** để tra cứu các trường dữ liệu. Xem [giới hạn](LIMITATIONS.md) khi thiếu thông tin khung, hết bộ nhớ đệm hoặc chưa có đối chứng.

## Các trang SOC

**Tổng quan** hướng dẫn cách đọc kết quả khi chưa có dữ liệu. Sau khi phân tích, trang này hiển thị số liệu đã lưu. Nhấp đúp một phiên để xem lại. **Mẫu theo phiên** cho biết số mẫu vào thời điểm hoàn tất từng phiên. **Lưu lượng quan sát** chỉ có số đo khi thu trực tiếp hoặc phát lại.

**Giám sát Wi-Fi** có hai cách dùng. Để kiểm tra thiết bị, vào **Thu trực tiếp · LIVE → Đọc mạng & thiết bị**. Thao tác này chưa thu gói. Chỉ bấm **Bắt đầu giám sát** khi đã chọn đúng mạng, đúng thiết bị và có quyền giám sát. Chức năng thu trực tiếp còn chờ [kiểm chứng phần cứng](LIVE_MONITORING_GUIDE.md). Để xem lại một bản ghi, vào **Phát lại · REPLAY**, thêm file, chọn tốc độ rồi bấm **Bắt đầu phát lại**.

**Cảnh báo:** lọc nguồn/mức độ/trạng thái, chọn sự kiện để đọc bằng chứng và review. Chọn trạng thái xử lý, mức độ theo policy hoặc chỉnh thủ công, bổ sung ghi chú rồi **Lưu cập nhật**. Các trường tải trạng thái hiện tại và giữ nội dung đang sửa khi làm mới nền. Cảnh báo là sự kiện cần xem xét, chưa tự xác nhận tấn công.

**Lịch sử kết quả** cho phép tìm theo tên file, nguồn, nhóm dự đoán và chất lượng. Nhấp đúp một dòng để đọc giải thích. Để đề nghị kiểm tra thủ công, chọn dòng, nhập tiêu đề và ghi chú rồi bấm **Tạo cảnh báo cần kiểm tra**. Bộ lọc thời gian có thể để trống hoặc nhập theo dạng `2026-12-12T08:00:00+07:00`.

**Mô hình AI:** giải thích model đọc thông tin gì; bảng cột AWID/TShark dành cho phần kỹ thuật. Chỉ số dataset local chỉ hiện khi báo cáo khớp hash artifact. Ảnh huấn luyện lịch sử được ghi nguồn riêng, không phải độ chính xác trên Wi-Fi hiện tại.

**Báo cáo:** chọn phiên hoàn tất theo tên file → **Tóm tắt kết quả → CSV → Tạo báo cáo**. Chọn báo cáo mới trong bảng rồi **Lưu file về máy**. Bản tóm tắt có hai cột **Nội dung – Kết quả**: tên file, số mẫu, Bình thường/Flooding/Giả mạo/Chèn gói, mẫu thiếu dữ liệu/điểm thấp, số cảnh báo và nhận định. Dùng **Chi tiết kỹ thuật** để lấy CSV từng dòng với các mã gốc, hoặc **Cảnh báo chi tiết** cho dữ liệu sự kiện. PDF vẫn là tóm tắt sự kiện khi capability sẵn sàng. Tạo từ kết quả phân tích chọn đúng phiên; xóa báo cáo cần xác nhận. Xem [kết quả đề tài và cách đọc báo cáo](KET_QUA_DE_TAI.md).

**Cài đặt:** lưu theme/cỡ chữ; cấu hình ngưỡng điểm thấp, batch và số dòng/trang qua API hiện có. Không train lại model. Mục tài nguyên đọc dung lượng và giới hạn thực từ backend.

Bảng có ô **Tìm trong trang hiện tại…** và sắp xếp bằng tiêu đề cột; tìm kiếm này áp dụng cho trang đã tải. Bộ lọc phía trên và Trước/Sau truy vấn toàn bộ dữ liệu đã lưu. Tooltip cho biết giá trị đầy đủ khi cột bị thu gọn. Thông báo lỗi/đang chờ/không có kết quả xuất hiện trong giao diện.

## Đóng ứng dụng

Đóng cửa sổ để dừng WebSocket, worker và backend. Nếu còn tác vụ, ứng dụng hỏi có dừng rồi đóng hay không. Chờ dọn tài nguyên hoàn tất; không tắt cưỡng bức trong lúc ghi dữ liệu. Dữ liệu demo/kiểm tra của đợt thiết kế nằm trong `work/soc-redesign-20261212-154231/`, tách khỏi runtime sử dụng của bạn.
