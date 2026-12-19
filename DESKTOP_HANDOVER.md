# Bàn giao WiFi Sentinel AI trên desktop · 16/12/2026

## Tinh gọn giao diện từ mốc `b9c583d`

[Xem 12 trang ảnh trước và sau](work/unslop-review-d470_f3h/doi-chieu-giao-dien.pdf) · [Kết quả kiểm thử](TESTING_REPORT.md) · [Cách chạy và phím tắt](HUONG_DAN_CHAY.md) · [Kịch bản bảo vệ](DEMO_GUIDE.md)

Đã sửa trực tiếp giao diện Qt của cả chín trang. Giữ các trình khởi chạy, API, dữ liệu, chính sách cảnh báo, mô hình và định dạng xuất. Để nhận biết bản đã sửa, mở **Cài đặt** và tìm ba thẻ, hoặc mở **Lịch sử dự đoán** và nhấn **Ctrl+F**. Mã đang nằm trong thư mục làm việc trên Kali. Tệp PDF và nhật ký ở thư mục `work/` chỉ có trên máy này.

| Trang | Điểm vướng trước khi sửa | Thao tác và dữ liệu sau khi sửa | Tệp trong `desktop/` | Bằng chứng Qt và giới hạn |
|---|---|---|---|---|
| Tổng quan | Biểu đồ cao che phần phiên gần đây | Thu gọn chỉ số, giữ chú giải và đường vào danh sách AI đánh dấu | `qt_pages.py`, `design.py` | ĐẠT · PDF tr. 1. Kiểm tra cả bộ đếm tổng hợp và dòng còn lưu |
| Phân tích tệp | Vùng chọn và các nút chiếm chỗ của kết quả | Chọn hoặc thả tệp cùng chỗ. Có thể mở chi tiết kiểm tra, lọc và giải thích ngay ở bảng | `inspection.py`, `sample_view.py` | ĐẠT · tr. 2–4. Tệp hỗn hợp và CSV 5 dòng trong kho thử |
| Giám sát mạng | Các lựa chọn ít dùng và biểu đồ trống chiếm nhiều chỗ | Tách Thu trực tiếp và Phát lại, thu gọn phần chưa dùng, giữ xác nhận và điều khiển phiên | `wireless.py` | ĐẠT phần mềm · tr. 5–6. CHƯA KIỂM THỬ thu vật lý |
| Lưu lượng mạng | Phải cuộn qua biểu đồ mới thấy DNS | Bảng của phiên đang chọn hiện trước. Mở Biểu đồ và thống kê khi cần. Giữ chín thẻ | `network.py` | ĐẠT · tr. 7. Thấy 2/2 dòng DNS thử. Bảng rộng vẫn cuộn riêng |
| Lịch sử dự đoán | Tên dài đẩy nhãn và điểm ra ngoài khung | Đặt dòng, nhãn, điểm, chất lượng và nguồn trước tên. Đổi bộ lọc áp dụng ngay. Giữ xem theo phiên và đề nghị kiểm tra | `qt_pages.py`, `design.py` | ĐẠT · tr. 8. Kiểm tra 1000 × 680, chữ 16 px và hai phạm vi tìm kiếm |
| Cảnh báo | Lời ghi tự động nằm trong ô ghi chú | Chọn dòng để xử lý. Tách nội dung tự động và bản nháp cá nhân. Giữ mở bằng chứng và đổi trạng thái | `qt_pages.py` | ĐẠT · tr. 9. Đổi dòng nhanh và lỗi lưu trong kho thử |
| Báo cáo | Nhiều nút hiện trước khi có tệp | Đưa phạm vi cạnh phiên, trạng thái cạnh tên báo cáo và hiện thao tác theo lựa chọn. Giữ các định dạng xuất | `reports.py` | ĐẠT · tr. 10. Kiểm tra phiên mất, giới hạn và xuất kèm ví dụ |
| Mô hình AI | Khó đối chiếu tên lớp và mã trong đoạn văn | Tách mã, tên tiếng Việt và nhãn kỹ thuật. Giữ đánh giá, tra cứu và trạng thái TCP/IP riêng | `model_view.py` | ĐẠT giao diện · tr. 11. Chờ dữ liệu độc lập |
| Cài đặt | Nhiều biểu mẫu và nút lưu cùng xuất hiện | Chia ba thẻ, hiện lưu và hủy theo thay đổi. Giữ xem trước, các quy tắc và chẩn đoán | `settings.py`, `net_settings.py` | ĐẠT · tr. 12. Lưu, hủy và mở lại kho thử |

**Thành phần chung.** `design.py` và `qt_app.py` giảm nền màu trên từng hàng, nhấn dòng đang chọn, thu gọn thanh đầu và chuyển tiêu điểm theo điều hướng. Tìm kiếm phía trên ở Lịch sử và Cảnh báo áp dụng trên kho theo điều kiện đã chọn. **Ctrl+F** giới hạn trong trang hiện tại.

**Giải thích và chuyển trang.** Trên trang 4 của PDF, hai ảnh đều thuộc bản đã chỉnh. Bên trái là bảng CSV, bên phải là hộp thoại của dòng được chọn. Điểm từng lớp và đóng góp TreeSHAP dùng thang riêng. Kiểm thử đối chiếu cùng mẫu từ kết quả, Lịch sử và Cảnh báo, mở đúng phiên mạng rồi quay lại, xuất tóm tắt của phiên đã chọn. Điểm phân loại chưa hiệu chỉnh.

Ảnh chụp từ Qt ngoài màn hình trên Kali với dữ liệu thử cách ly, đã che định danh trong bản PDF. Xem [nhật ký X11](work/unslop-review-d470_f3h/x11.log) để phân biệt lần chạy trình khởi chạy trên màn hình VMware. Chưa kiểm tra Windows, Live vật lý hoặc tải dài hạn trong đợt này. Hai SHA-256 vẫn trùng bảng bên dưới.

## Hồ sơ nâng cấp trước khi tinh gọn · Mốc `1f55f0b`

Bản làm việc trên Kali VMware cải tiến cả chín màn hình PySide6. Hành trình ngoại tuyến đã chạy qua kiểm tra tệp, suy luận bằng hai tệp mô hình của dự án, giải thích một dòng và đọc lại bản tóm tắt đúng phiên. Đã thử Replay bằng dữ liệu kiểm thử riêng. **Live trên thiết bị vật lý, Windows và hiệu quả phát hiện trên dữ liệu độc lập vẫn chưa được xác minh.**

- [Hướng dẫn chạy](HUONG_DAN_CHAY.md) · [Kịch bản bảo vệ khoảng bốn phút](DEMO_GUIDE.md) · [Nhật ký theo nhóm](PROGRESS.md) · [Bảng kế hoạch và nguồn dữ liệu](PROJECT_PLAN.md)
- [Kiểm thử toàn bộ sau thay đổi](work/desktop-20261216/acceptance.log) · [Ảnh giải thích mẫu kiểm thử](work/desktop-20261216/xai-contract.png) · [Đo và đọc lại PDF](work/desktop-20261216/pdf-measure.log)
- Ảnh và nhật ký nằm trên máy cục bộ trong `work/desktop-20261216/`. Các liên kết này, `PROGRESS.md` và `PROJECT_PLAN.md` có thể không có trong bản sao Git vì quy tắc bỏ qua hiện hành.

## Đúng bản và đúng kho dữ liệu ở đợt trước

Thư mục gốc là `/home/kali/Projects/AnToanMangKhongDay`, nhánh `main`, mốc `1f55f0b`. Đã loại thư mục lồng khỏi phạm vi. Lúc khảo sát không có tiến trình Sentinel hoặc Uvicorn đang dùng kho để đối chiếu phiên bản. Bản chạy X11 trong lần kiểm tra này dùng trực tiếp `scripts/desktop.py` và mã đã sửa trong thư mục đó. Có thể nhận biết bằng nút **Phân tích tệp mới**, nhóm **Kiểm tra kết quả** bên trái và ba thẻ nội dung của **Mô hình AI**. Chỉ xem mã commit chưa đủ để nhận ra các sửa đổi cục bộ.

Checkout ban đầu thiếu `AGENTS.md`, `PROJECT_PLAN.md`, `PROGRESS.md` và đề xuất HTML. Đã đọc ba tệp quản trị từ bản cha của `f1c505b` trong lịch sử Git. Bảng kế hoạch và nhật ký mới ghi riêng lần làm việc này. Đã giữ các tệp có sẵn, gồm tài liệu, mã huấn luyện, script và bộ kiểm thử chưa được theo dõi. Không commit, đẩy Git, phát hành, cài thêm gói, cập nhật máy ảo hoặc thay thiết bị.

| Nơi chạy | Lệnh tại gốc dự án và mức xác minh |
|---|---|
| Kali VMware | **ĐẠT** với `.venv/bin/python -B scripts/desktop.py --runtime-dir work/demo-runtime`, dùng một thư mục tạm mới theo từng lần thử thay cho tên minh họa. Chỉ một dịch vụ loopback cho mỗi kho. |
| Kho vận hành hiện có | **CHƯA KIỂM THỬ** bằng dữ liệu cá nhân. Lệnh mặc định `.venv/bin/python -B scripts/desktop.py` mở `runtime/`. Đóng dịch vụ khác dùng cùng kho trước khi mở. |
| Windows | **BỊ CHẶN** do không có phiên Windows hoặc ổ D:. Đã đối chiếu mã `start.bat`. Trong PowerShell dùng `.\start.bat` hoặc `.\start.bat --runtime-dir .\work\demo-runtime` ở đúng dự án trên ổ chỉ định. Chưa kiểm chứng việc chạy hay đồng bộ giữa hai hệ điều hành. |

## Chín trang và bằng chứng

Mỗi trạng thái **ĐẠT** dưới đây chỉ áp dụng cho phép kiểm ghi cùng hàng. Tên tệp giao diện tính từ `desktop/`, tên bài thử tính từ `tests/`. Các ảnh trước và sau ở bảng này đều là cửa sổ thật của Qt chạy ngoài màn hình trên Kali, chủ đề tối, 1366 × 768, kho cách ly rỗng. Ảnh minh họa bố cục không chứng minh kết quả phát hiện.

| Trang | Trước và chức năng giữ | Sau và thao tác có thể kiểm tra | Tệp chính | Kết quả, ảnh và giới hạn |
|---|---|---|---|---|
| Tổng quan | Thông tin mạng đứng trước AI. Giữ biểu đồ, phiên và cảnh báo gần đây. | Bốn bộ đếm mở đúng phạm vi. Số dòng còn lưu tách khỏi tổng. Thống kê thiếu hiện —. Phiên mạng gần nhất có đường riêng sang DNS và nhóm sự kiện. | `qt_pages.py`, `design.py`, `database/queries.py` | **ĐẠT** `test_desktop_journeys` với kho rỗng, có dữ liệu và phiên cũ thiếu chỉ số. [Trước](work/desktop-20261216/before/dark-dashboard.png) · [Sau](work/desktop-20261216/after/dark-dashboard.png). Cảnh báo tính trên toàn kho. |
| Phân tích tệp | Giữ kéo thả nhiều tệp, kiểm tra, hủy, phân bố, sai số, lịch sử và thông tin kỹ thuật. | Ba bước, trạng thái theo tệp, lựa chọn nâng cao, thu vùng nhập khi có kết quả. Chọn ô ma trận để tìm dòng khớp cả hai nhãn. | `inspection.py`, `presentation.py`, `sample_view.py` | **ĐẠT** `test_desktop_inspection`, `test_file_preview`, `test_ui_roundtrip` với tệp Unicode, rỗng, thiếu trường, hủy và nhập lại. [Trước](work/desktop-20261216/before/dark-analysis.png) · [Sau](work/desktop-20261216/after/dark-analysis.png). Số cột xem trước không cho biết độ phủ của từng dòng. |
| Giám sát mạng | Giữ Thu trực tiếp, Phát lại, khung, thiết bị, AP đã duyệt, biểu đồ và chi tiết. | Nút dừng gắn với phiên, giữ nguồn được chọn khi thiết bị mất, nêu lý do chờ, xác nhận trước thay đổi chế độ. | `wireless.py`, `qt_app.py` | **ĐẠT** Replay và hợp đồng Live trong `test_desktop_monitor`, `test_wifi_mode`. [Trước](work/desktop-20261216/before/dark-live.png) · [Sau](work/desktop-20261216/after/dark-live.png). **BỊ CHẶN** phép thu phần cứng ngoài phạm vi ủy quyền. |
| Lưu lượng mạng | Giữ Gói tin, Luồng, DNS, ARP, Thiết bị, Liên kết, Cảnh báo, Nhóm sự kiện, AI mạng và cửa sổ bảo mật Wi-Fi. | Theo mã phiên, nguồn, thời gian và phạm vi lưu. Đổi nhanh không dùng phản hồi cũ. Bộ chọn, tab cuộn, bộ lọc, phân trang và đường đến báo cáo cùng phiên. | `network.py`, `design.py` | **ĐẠT** `test_desktop_monitor`, `test_multilayer_api` và `test_ui_roundtrip`. [Trước](work/desktop-20261216/before/dark-network.png) · [Sau](work/desktop-20261216/after/dark-network.png). Dữ liệu khung không bảo đảm có DNS. |
| Cảnh báo | Giữ tìm kiếm, ưu tiên, ghi chú, ba trạng thái xử lý và mô tả kỹ thuật. | Lọc **Cần xem** bao gồm bằng chứng mới sau xử lý. Mở mẫu liên quan hoặc sự kiện mạng cùng phiên. Giữ nháp theo ID khi đổi dòng và khi lưu lỗi. | `qt_pages.py`, `database/queries.py` | **ĐẠT** `test_desktop_review` và `test_desktop_journeys` trên SQLite thử. [Trước](work/desktop-20261216/before/dark-alerts.png) · [Sau](work/desktop-20261216/after/dark-alerts.png). Danh sách chọn giới hạn 100 mẫu liên quan, nháp chỉ trong bộ nhớ. |
| Lịch sử dự đoán | Giữ thời gian, nguồn, nhãn, chất lượng, khung và đề nghị kiểm tra có chủ ý. | Dùng chung lịch sử phiên với trang tệp. Tìm theo mã phiên. Lọc ba lớp bất thường trước phân trang, độc lập với điểm thấp. Enter mở dòng, Esc giữ trang và vị trí. | `qt_pages.py`, `qt_base.py`, `sample_view.py` | **ĐẠT** `test_desktop_review`, `test_desktop_inspection` và `test_results_layout`. [Trước](work/desktop-20261216/before/dark-history.png) · [Sau](work/desktop-20261216/after/dark-history.png). Ô tìm thêm chỉ trong trang. |
| Mô hình AI | Giữ metadata, bảng đặc trưng và ảnh huấn luyện. | Ba phần phân biệt mô hình, đánh giá và ánh xạ đầu vào. Mở ảnh gốc, tìm theo tên trường hoặc chỉ số AWID. Xác thực báo cáo trước khi hiển thị. | `model_view.py`, `qt_app.py` | **ĐẠT** `test_desktop_review` và `test_desktop_journeys` với mô hình nạp, lỗi nạp, thiếu báo cáo, báo cáo thử sai thứ tự hoặc hash. [Trước](work/desktop-20261216/before/dark-model.png) · [Sau](work/desktop-20261216/after/dark-model.png). **BỊ CHẶN** đánh giá AWID Test thực. |
| Báo cáo | Giữ PDF, XLSX, CSV báo cáo và CSV 75 trường. | Chọn đúng phiên, xem trước phạm vi, kèm tối đa một ví dụ TreeSHAP, ẩn định danh trên bản tóm tắt, mẫu riêng cho TCP/IP, hủy xuất, chống ghi đè. | `reports.py`, `api.py`, `services/ai_summary.py`, `services/reports.py` | **ĐẠT** `test_desktop_reports` và `test_csv_roundtrip`, đọc lại các định dạng. [Trước](work/desktop-20261216/before/dark-reports.png) · [Sau](work/desktop-20261216/after/dark-reports.png). Cần hệ thống tệp cho phép tạo liên kết cứng khi lưu bản tải. |
| Cài đặt | Giữ thiết lập giao diện cục bộ, tham số dịch vụ và đầy đủ quy tắc mạng. | Xem trước, hủy, lưu theo nhóm, khóa lưu khi có tác vụ. Tách dung lượng và chẩn đoán chỉ đọc. | `settings.py`, `net_settings.py`, `qt_app.py`, `services/jobs.py` | **ĐẠT** `test_desktop_journeys` lưu, khởi động lại, so toàn bộ cấu hình trả về, thử lỗi ghi và mất kết nối. [Trước](work/desktop-20261216/before/dark-settings.png) · [Sau](work/desktop-20261216/after/dark-settings.png). Tìm thấy công cụ chưa xác nhận quyền thu. |

## Thành phần chung và cách đọc dữ liệu

**ĐẠT** với Qt thật trên Kali. `qt_app.py`, `design.py` và `qt_base.py` giữ biểu tượng khiên, tiêu đề 54 px, hai bảng màu, cỡ chữ 12–16 px, thanh bên mở hoặc thu gọn, tên truy cập, tiêu điểm bàn phím và hộp thoại giới hạn theo màn hình. Bảng nhiều cột cuộn bên trong bảng. Với màn hẹp, bộ lọc chia hàng và bảng tự tính số dòng còn chỗ trước thanh phân trang. Lịch sử và Cảnh báo có vùng chi tiết dưới bảng. Ctrl+R làm mới. Dữ liệu mất kết nối được ghi là cũ kèm lần liên lạc cuối khi biết.

Nguồn Tệp, Phát lại và Trực tiếp được lưu riêng với phương pháp Wi-Fi, TCP/IP hoặc kết hợp. Mô hình đã nạp là trạng thái ứng dụng. Chỉ phiên có bằng chứng phù hợp mới được mô tả là đã chạy mô hình. TCP/IP có quy tắc và thống kê riêng. Trên máy thử, mô hình TCP/IP chưa được huấn luyện. Lỗi nạp mô hình Wi-Fi khi khởi động chặn khởi chạy dịch vụ chung, phần trợ giúp và ảnh mô hình cục bộ vẫn xem được.

- **Mẫu đã phân tích** lấy từ tổng số dòng CSV hoặc gói đã đọc của các phiên hoàn tất còn lưu. **Đã phân loại** là các mẫu Wi-Fi có dự đoán. Mẫu thiếu dữ liệu bị loại khỏi mẫu số phân loại. Điểm dưới ngưỡng giữ nguyên nhãn và có thể trùng với **AI đánh dấu**.
- **AI đánh dấu** gồm các lớp dự đoán 1, 2 và 3. Tổng hợp có thể nhiều hơn số dòng còn lưu. Cảnh báo là nhóm bằng chứng tự động hoặc đề nghị xem xét thủ công. **Cần xem** gồm cảnh báo có hiệu lực chưa xử lý, đang xem hoặc đã xử lý nhưng có số mẫu vượt mốc đã duyệt.
- Lọc trên SQLite trước `LIMIT` và `OFFSET`. Tên phiên, nguồn, thời điểm xử lý và thời điểm gói được phân biệt khi có đủ dữ liệu. Đếm theo phiên gần nhất tách khỏi số cộng trên toàn kho. Một giá trị chưa biết hiện —. Thiếu cảnh báo không chứng minh mạng an toàn.
- Nhóm API bổ sung tương thích ngược ở `backend/app/main.py`, `api/schemas.py`, `api/network.py`, `database/queries.py`, `services/jobs.py`. Các tham số mới gồm `flagged`, `attention`, `network_only`. `incomplete_counts` đánh dấu bộ đếm thiếu. Không thay schema SQLite. Giữ dịch vụ loopback, hàng đợi nền, giới hạn tải và phân lô.
- Báo cáo còn liên quan `services/pdf_report.py` và `services/report_summary.py`. Bản trình bày ẩn tên tệp và các định danh mạng theo danh sách trường cho phép. Mã phiên, thời gian và số dòng mẫu vẫn phục vụ đối chiếu. Đây là giới hạn khi chia sẻ. CSV 75 cột dùng nhập lại giữ thứ tự, dấu chấm thập phân và dấu ? cho dữ liệu thiếu. CSV báo cáo dùng để đọc và có bảo vệ công thức.

## Giải thích một mẫu

**ĐẠT** với `test_desktop_inspection`, `test_desktop_journeys` và `test_desktop_monitor`. Đường dùng chung từ dòng kết quả, Lịch sử, bằng chứng Cảnh báo và khung Wi-Fi gọi `GET /api/detections/{id}/explanation` sau thao tác mở mẫu. Hộp thoại bỏ phản hồi trễ, sai mẫu hoặc sai phiên, chỉ dùng điểm đã lưu. Khi mất vector hoặc không khớp phiên bản, giữ lý do do dịch vụ trả về. Mở xem không tự ghi một cảnh báo.

Kiểm thử CSV có tên Unicode, hai dòng và 75 đầu vào. Dòng đầu chỉ quan sát được một giá trị 0, dòng sau thiếu toàn bộ. Đã kiểm tra một dự đoán, một dòng thiếu dữ liệu, bốn điểm thật trên cùng thang, giá trị nền cộng tổng đóng góp bằng điểm thô của từng lớp và cùng dữ liệu khi mở lại qua Lịch sử. Phần đọc nhanh lấy tối đa ba đóng góp khác 0 theo trị tuyệt đối. Phần kỹ thuật cho chọn lớp, xem trường thiếu và giá trị đầu vào. Đóng góp TreeSHAP cho biết chiều thay đổi điểm thô. Điểm phân loại chưa hiệu chỉnh không đo xác suất xâm nhập hoặc quan hệ nhân quả.

[Ảnh hộp thoại tối](work/desktop-20261216/xai-dark.png) và [ảnh hộp thoại sáng](work/desktop-20261216/xai-light.png) có dải nhận diện kiểm thử và đã thay dòng định danh bằng mô tả cách ly. [Nhật ký đo](work/desktop-20261216/F-xai.log) ghi 81,8 ms cho một lần từ thao tác mở đến khi nhận nội dung, gồm HTTP nội bộ và cập nhật Qt. Khi chụp lại cả hai chủ đề, [một lần mở khác](work/desktop-20261216/xai-screens.log) mất 139,3 ms. Dữ liệu tổng hợp kiểm thử chỉ chứng minh hành vi phần mềm.

### Nguồn đánh giá

`backend/app/core/evaluation.py` bổ sung hai mã băm do engine đã nạp cung cấp, số dòng toàn tập tách và số dòng đánh giá cho JSON của trình đánh giá hiện tại. Phép tính và đường suy luận giữ nguyên. `desktop/model_view.py` đọc riêng báo cáo tập tách sẵn trong `work/evaluation.json` và bản AWID Test theo cấu trúc cũ trong `work/awid-test-search/*/evaluation.json` hoặc `work/evaluation.json`. Giới hạn 128 KiB mỗi báo cáo, kiểm tra SHA-256, lớp, số mẫu, chỉ số hữu hạn và chiều ma trận. Báo cáo cũ không ghi đủ phiên bản sẽ không được gán cho mô hình hiện tại. Việc mở tab không chạy đánh giá hoặc nạp bộ dữ liệu.

**ĐẠT** hợp đồng hai định dạng bằng JSON cách ly và bộ đánh giá dùng đối tượng thử. **BỊ CHẶN** đo thực tế vì thiếu AWID Test và dữ liệu giữ lại hợp lệ. Không đưa số liệu kiểm thử giả vào giao diện vận hành. Kết quả tệp có nhãn nằm trong **Sai số AI** của phiên đó. Ảnh huấn luyện và độ quan trọng toàn mô hình có nguồn riêng. **Chờ dữ liệu độc lập**.

## Kiểm tra hành trình A–I

| Hành trình | Trạng thái, bước đã chạy và giới hạn |
|---|---|
| A · Tệp đến báo cáo | **ĐẠT** trong `test_real_model_offline_contract`. Qt kiểm tra một tệp rỗng cùng một CSV hợp lệ, chạy mô hình, mở mẫu, chuyển sang báo cáo, lưu và đọc lại CSV có TreeSHAP, đúng phiên và mã mẫu. Hộp chọn đường dẫn dùng thư mục thử. |
| B · Tổng quan đến giải thích | **ĐẠT** [bộ đếm đến TreeSHAP](work/desktop-20261216/F-evidence.log) với tệp thử chính sách đã có trong dự án, qua mô hình gốc. Chọn một mẫu AI đánh dấu, kiểm tra đúng ID, có đóng góp, Esc giữ dòng và bộ lọc. Kiểm thử riêng kiểm tra phân trang và thông báo khi phiên bản không khớp. |
| C · Sai số AI | **ĐẠT** liên kết ma trận tới đúng cặp nhãn, mẫu và phiên. Nhãn khác dự đoán được đặt riêng trong kiểm thử đường dẫn, không dùng để đánh giá mô hình. |
| D · Chỉ IP | **ĐẠT** [hành trình Qt chỉ IP](work/desktop-20261216/ip-flow.log) với PCAP Ethernet 7 gói. Chọn bộ lọc DNS và nguồn quy tắc, mở và đóng hộp thoại sự kiện đúng mã phiên, xuất và đọc lại CSV tóm tắt mạng có nguồn Offline, không có AWID. Cấu hình quy tắc chỉ áp dụng trong kho thử của lượt đó. |
| E · Kết hợp | **ĐẠT** [phiên kết hợp trên Qt](work/desktop-20261216/F-mixed.log). Từ DNS sang kết quả Wi-Fi, lọc chất lượng và chọn dòng. Quay lại DNS, mở sự kiện do quy tắc tạo và đối chiếu phiên. Khi trở về cùng phiên, giữ bộ lọc chất lượng, ID dòng Wi-Fi, tab, bộ lọc nguồn và sự kiện mạng đã chọn. Có kiểm thử riêng cho phản hồi cũ khi đổi phiên. |
| F · Xử lý cảnh báo | **ĐẠT** [bằng chứng nhóm tự động](work/desktop-20261216/F-evidence.log). Với tệp kiểm thử cách ly, mô hình và chính sách đang dùng tạo một nhóm từ năm dòng. Chọn đúng mẫu qua cảnh báo, so toàn bộ TreeSHAP với Lịch sử, lưu ghi chú và trạng thái. Số cảnh báo cần xem giảm, số dự đoán giữ nguyên. Có ca riêng về nháp, lưu lỗi, mất phiên bản và đề nghị thủ công. |
| G · Phát lại và dừng | **ĐẠT** với TShark, PCAPNG 876 byte, 8 gói, 2 dòng DNS. Truy lại Lịch sử đúng mã và nguồn, phiên hoàn tất xuất CSV có đúng mã và Replay. Dừng một phiên thứ hai bằng giao diện và kiểm tra không còn gói tạm. Phiên hủy không đủ điều kiện xuất. **ĐẠT** hợp đồng Live qua mô phỏng. **BỊ CHẶN** Live vật lý, không được phép thu trong đợt này. |
| H · Lỗi và kết nối | **ĐẠT** mô phỏng mất HTTP, hiện lần liên lạc cuối, khóa lưu, làm mới và dùng lại cùng đối tượng theo dõi sự kiện. Đóng cửa sổ dừng bộ hẹn giờ, luồng nền, kênh sự kiện và dịch vụ do ứng dụng sở hữu. **CHƯA KIỂM THỬ** gián đoạn mạng kéo dài trên máy thật. |
| I · Thiết lập | **ĐẠT** xem trước và hoàn tác, lưu chủ đề, cỡ chữ, thanh bên, ngưỡng, lô, số dòng và quy tắc. Mở lại cùng kho thử, so giá trị giao diện với API. Đã thử hộp thoại xác nhận 12–16 px ở cả hai chủ đề. **CHƯA KIỂM THỬ** mọi tổ hợp trình đơn hệ điều hành Windows. |

## Kết quả kiểm thử và ảnh

**ĐẠT** [156/156 trước sửa](work/desktop-20261216/before.log) trong 65,900 giây và [188/188 sau sửa](work/desktop-20261216/acceptance.log) trong 103,065 giây, mã thoát 0, không bỏ qua. Không có lỗi tồn tại ở lượt nền. Thời gian chạy cả bộ không phải phép so hiệu năng giữa hai bản vì số bài và tải máy khác nhau. Lệnh tái hiện từ gốc dự án với môi trường sẵn có trên Kali như sau.

```bash
QT_QPA_PLATFORM=offscreen TMPDIR="$PWD/work/server-temp" PYTHONPATH="$PWD" \
  OMP_NUM_THREADS=2 OPENBLAS_NUM_THREADS=2 .venv/bin/python -B -m unittest discover -s tests -v
```

Bổ sung năm tệp `tests/test_desktop_{inspection,journeys,monitor,reports,review}.py`. Đồng bộ kiểm tra căn phải số trong `test_results_layout.py`, xác nhận thay đổi chế độ qua đối tượng thử trong `test_wifi_mode.py` và chờ vùng xem trước web tải xong trong `test_ui_roundtrip.py`. Kiểm thử còn chạy đường nhập lại CSV, CLI, FastAPI, WebSocket, trình duyệt cục bộ và xử lý TShark ngoại tuyến. Không sửa mã huấn luyện hoặc suy luận.

- **ĐẠT sau sửa** lỗi chọn nhầm dòng lúc chờ bộ lọc, giữ biểu mẫu cũ khi kết quả mất và hiện trạng thái cũ trong Cài đặt. Ca phiên cũ thiếu số tổng hợp vẫn mở được dòng chi tiết thực có. Thử kết nối và các trường hợp lỗi có chủ ý dùng dữ liệu cách ly.
- **ĐẠT sau sửa** tại chiều rộng vùng nội dung 764 px, chiều cao 608 px và chữ 16 px. Bộ lọc cắt nhãn, sau khi chia hàng lại đẩy nút phân trang xuống dưới. Đã đo vị trí bảng và nút phân trang, giữ các hàng nguyên vẹn. [24 bài chạy lại](work/desktop-20261216/F-layout.log).
- **ĐẠT** 648 lượt Qt ngoài màn hình. Mỗi tỷ lệ Qt [100%](work/desktop-20261216/geo-1.log), [125%](work/desktop-20261216/geo-1.25.log), [150%](work/desktop-20261216/geo-1.5.log) có 216 lượt, gồm 9 trang × 2 chủ đề × 2 trạng thái thanh bên × 6 tổ hợp. Các tổ hợp là 1000 × 680 với chữ 12, 14, 16 px, 1366 × 768 với 14 px, 1920 × 1080 với 16 px và 1918 × 920 với 14 px. Đo chiều ngang trang, kích thước cửa sổ, chiều rộng chữ và biểu tượng trên nút đang hiện. Không ghi nhận vi phạm hoặc lỗi ứng dụng. [Kiểm tra bổ sung 12 lượt trên ba tab mô hình](work/desktop-20261216/tabs.log) sau khi tách hai cấu trúc báo cáo. Những phép đo này không bao phủ mọi chuỗi dữ liệu hoặc mọi hộp thoại hệ điều hành.
- **ĐẠT** [trình khởi chạy trên Kali X11](work/desktop-20261216/x11-delivery.log). Màn hình ban đầu 1918 × 920, khi kiểm tra trực tiếp là 1918 × 959, cửa sổ tối đa 1908 × 888. Dùng `runpy` chạy chính `scripts/desktop.py` và Qt xcb, mở mỗi trang ba lần, đổi chủ đề, chụp riêng cửa sổ, xác minh không có phiên chạy và kiểm tra dọn tài nguyên. Tự động hóa tương tác bằng Qt, không thử cài đặt DPI của hệ điều hành.
- Một số lượt lệnh gộp trung gian kết thúc với mã 143. Không tính các lượt đó là đạt. Các lượt hồi quy, chụp, đo hình học và kiểm tra trình khởi chạy dùng làm bằng chứng đã chạy lại hết với mã thoát 0.

**Ảnh theo môi trường** · [Trước, tối](work/desktop-20261216/before-dark-9.png) · [Sau, tối](work/desktop-20261216/after-dark-9.png) · [Sau, sáng](work/desktop-20261216/after-light-9.png) · [Kali X11, sáng](work/desktop-20261216/kali-x11-light-9.png). Mỗi thư mục [trước](work/desktop-20261216/before/), [sau](work/desktop-20261216/after/) và [X11](work/desktop-20261216/kali-x11/) chứa 18 ảnh gốc hai chủ đề. Ví dụ màn hẹp [Tổng quan](work/desktop-20261216/dashboard16.png), [Cảnh báo](work/desktop-20261216/alerts16.png) và [Lịch sử](work/desktop-20261216/history16.png). Ảnh chụp trạng thái rỗng không chứa lịch sử người dùng.

## Đo tài nguyên và thời gian

Kali Linux Rolling 2026.3 trên VMware, Intel Core i7-1365U, 4 vCPU, RAM khoảng 7.905 MiB, Python 3.13.18, Qt và PySide6 6.12.1, mô hình giới hạn 2 luồng CPU. Có lúc hệ thống chạy đồng thời các bài thử tách kho. Các số dưới đây là quan sát tại máy này, chưa đo tải kéo dài, tệp gần hạn mức hoặc toàn bộ cây tiến trình con.

| Phép đo | Số lần, đầu vào và kết quả |
|---|---|
| Khởi tạo Qt ngoài màn hình | Một lần mỗi bản ở 1366 × 768, kho rỗng, từ lúc dựng cửa sổ đến khi có trạng thái dịch vụ và hàng đợi trống. [Trước](work/desktop-20261216/before-screen.log) 2,309 giây, RSS đỉnh 394,48 MiB. [Sau](work/desktop-20261216/after-screen.log) 3,379 giây, RSS đỉnh 397,34 MiB. Đỉnh tính cả 18 lượt chụp. |
| Phiên bản chạy X11 cuối | Một tiến trình ứng dụng, kho thử rỗng, 27 lượt chuyển trang và 18 ảnh. Sẵn sàng sau 3,940 giây. Đến trước lúc đóng, 6,562 giây CPU trên 7,717 giây thực, xấp xỉ 85,0% một lõi trong bài mở và vẽ liên tục. RSS đỉnh 425,80 MiB. Đây không phải mức dùng CPU khi chờ. |
| Phân tích đến báo cáo | [Một lượt kiểm thử Qt](work/desktop-20261216/flow-measure.log) với CSV hai dòng, tệp rỗng và CSV đối chiếu một dòng, mở XAI nhiều lần, lưu CSV, đọc lại và đóng. 6,216 giây thực, 5,942 giây CPU, khoảng 95,6% một lõi, RSS đỉnh 401,10 MiB. Tính cả nhập thư viện và bộ kiểm thử. Mở mẫu lần đầu trong lượt này mất 155,7 ms. |
| Mở trang | [72 lượt mỗi trang](work/desktop-20261216/measurements.log) trên kho rỗng, đo từ điều hướng tới hàng đợi trống và xử lý thêm 6 vòng sự kiện Qt. Trung vị theo ms lần lượt là Tổng quan 48,5 · Phân tích tệp 30,0 · Giám sát 52,9 · Lưu lượng 22,8 · Lịch sử 33,6 · Cảnh báo 32,3 · Báo cáo 32,8 · Mô hình 43,3 · Cài đặt 16,5. Đỉnh RSS lớn nhất trong ma trận là 433,75 MiB ở tỷ lệ 150%. |
| PDF A4 | [Chín lượt, ba lần mỗi loại](work/desktop-20261216/pdf-measure.log), đo từ yêu cầu tạo đến khi tải đủ byte qua loopback. Trung vị CSV 937 byte, hai dòng có ví dụ XAI đạt 66,3 ms. Ethernet PCAP 600 byte, bảy gói đạt 25,7 ms. PCAPNG kết hợp 876 byte, tám gói có ví dụ XAI đạt 68,6 ms. Không gồm thao tác chọn tệp và lưu ra ổ đích. Đọc lại bằng pdfinfo và pdftotext, kiểm tra tiếng Việt, nguồn, mã phiên và ẩn định danh. |
| Dung lượng logic | [Số đo tại thời điểm kiểm tra](work/desktop-20261216/measurements.log) gồm dự án 21,44 MiB, môi trường 565,55 MiB và kho vận hành 72,51 MiB, tổng 659,51 MiB. Loại riêng Git, kho kiểm thử, dữ liệu huấn luyện và bản lồng. SQLite gồm WAL và SHM 70,76 MiB, capture 1,67 MiB, báo cáo 0,08 MiB. Chỉ đọc kích thước, không mở nội dung kho thật. |

**ĐẠT trong phạm vi đo** các mốc RSS dưới 1 GiB, dung lượng dưới 3 GiB, SQLite dưới 200 MiB và capture dưới 500 MiB. **CHƯA KIỂM THỬ** bộ nhớ và độ trễ ở mức tải tối đa, CPU khi chờ lâu, phông chữ và giới hạn hệ thống tệp trên Windows. Thử hạn mức báo cáo thu nhỏ, lỗi quyền ghi mô phỏng, hủy xuất, trùng tên và không còn tệp tạm trong `test_desktop_reports`. Không cố làm đầy ổ đĩa.

## Toàn vẹn và phần còn lại

| Tệp trong saved_models | SHA-256 trước sửa và sau nhóm F | Kết quả |
|---|---|---|
| `wifi_ids_lgbm.pkl` | `462369cc62294de2f5687d6f69a35328d474c3df2593972e85c9dc07a94f5ffd` | **ĐẠT** |
| `model_features.pkl` | `757dfd451c0ec105ad5fa55315c968dcce3970a961d18bf48a091f571fdd6dc1` | **ĐẠT** |

Đã so [mốc A](work/desktop-20261216/hashes-A), B, C, D, E và [mốc F](work/desktop-20261216/hashes-F). Hai tệp giữ nguyên. Engine xác nhận 75 trường theo thứ tự và bốn lớp 0 Bình thường (Normal), 1 Gửi gói dồn dập (Flooding), 2 Giả mạo danh tính (Impersonation), 3 Chèn gói tin (Injection). Không tự huấn luyện, không chạy `evaluate_and_save()`, không thay thuật toán hoặc tải dữ liệu.

**Bản đang mở trên Kali.** Khi kiểm tra lại cuối đợt, có một tiến trình `scripts/desktop.py` bên ngoài kho thử chạy từ cùng thư mục lúc 08:48 ngày 16/12, dùng kho vận hành. Nó khởi động trước các lần sửa cuối ở bảng, Tổng quan và Mô hình AI. Không dừng hoặc kết nối vào tiến trình đó. Dung lượng vận hành có thể thay đổi theo thời điểm đo. Khi đã kết thúc công việc trong cửa sổ cũ, đóng cửa sổ rồi mở lại một lần để dùng toàn bộ mã mới.

Bước cần môi trường riêng là kiểm tra Windows trên ổ D: và bộ dữ liệu độc lập được phép. Kiểm chứng Live cần ủy quyền cụ thể cho thiết bị và mạng. Đợt này không thu vật lý, không đổi chế độ adapter, không kiểm thử tấn công và không đưa dữ liệu ra ngoài.
