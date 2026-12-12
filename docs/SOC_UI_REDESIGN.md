# Desktop SOC — thiết kế và kiểm tra ngày12/12/2026

Theo phản hồi sau bàn giao, lỗi nhảy24px khi tự làm mới đã được tái hiện và sửa. Thanh chờ giữ vùng bố cục cố định; bảng không reset khi dữ liệu không đổi, giữ lựa chọn/vị trí cuộn khi cập nhật. Kiểm tra bổ sung36pass/1bài Tkinter cũ bỏ chọn; theo dõi cả tám trang qua nhịp cập nhật thật ở1000px xác nhận vị trí ổn định. Bằng chứng trước/sau: UI stability (cục bộ, `work/ui-stability-20261212-173723/README.md`). Kết quả toàn bộ bên dưới là snapshot của lượt thiết kế trước đó.

Desktop mặc định đã chuyển sang **PySide6 Essentials6.12.1 + QSS**, dùng lại client, worker, WebSocket và dịch vụ local hiện có. `start.bat` mở app Qt qua `scripts/desktop.py`; Tkinter và web cũ được giữ để tương thích. Đợt này không sửa backend, train lại hoặc ghi model, đổi driver/mạng, thực hiện thu Wi-Fi hay truy cập GitHub.

## Thiết kế dùng chung

| Thành phần | Thực hiện |
|---|---|
| Bảng màu | Dark mặc định: navy/slate, nền `#0b111d`, panel `#121d2e`, cyan `#42cee5`; Light: nền `#f2f5fa`, panel trắng, cyan `#08758c` |
| Trạng thái | Xanh lá: bình thường/hoàn tất; vàng: cần xem xét; đỏ: lỗi/nguy hiểm. Chữ và nhãn luôn đi kèm màu |
| Chữ/icon | Segoe UI có sẵn, cỡ chữ12–16px theo DPI Windows; SVG local đồng nhất, không tải font/icon ngoài |
| Điều hướng | Sidebar236px hoặc74px thu gọn, trang đang chọn, tooltip, Ctrl+K; header gọn khi cửa sổ hẹp |
| Thành phần | Card, KPI4/2 cột, nút, input, badge, bảng, biểu đồ QPainter, kéo thả, ảnh co theo vùng chứa, dialog xác nhận và toast |
| Bảng | Model/view tối đa200 dòng đã tải, sort số đúng giá trị, tìm trong trang, bộ lọc backend và phân trang ở lịch sử/cảnh báo/phiên/báo cáo |
| Trạng thái giao diện | Chờ xử lý, tiến độ chưa biết tổng, rỗng, lỗi, hủy, kết quả tạm, thiếu dữ liệu và lưu trữ chưa xác nhận được trình bày riêng |
| Hộp chọn/lưu file | QFileDialog không dùng dialog Windows native; theme/QPalette đồng bộ, chữ/vùng chọn rõ, icon điều hướng sáng, cột tiếng Việt và sidebar D:/work đủ rộng |

Không thay backend/policy để tạo số liệu đẹp. KPI, phân bố nhãn và cảnh báo lấy từ API. Biểu đồ số mẫu theo phiên ghi rõ ý nghĩa; số đo gói/giây chỉ có khi Live/Replay thực sự công bố. Thiếu dữ liệu hiện hướng dẫn, không sinh biểu đồ/sự kiện giả. Nguồn Offline/Replay/Live giữ riêng trong API và kho dữ liệu.

`desktop/design.py` chứa token/QSS, icon và component; `qt_base.py` chứa bố cục/trạng thái/phân trang/dialog; `qt_pages.py` chứa tám workspace; `qt_app.py` quản lý shell, theme và vòng đời. `presentation.py` tiếp tục diễn giải kết quả bằng lời. Metadata/cột model nằm trong phần kỹ thuật.

## Chức năng và bằng chứng

| Màn hình/phạm vi | Kiểm tra đã thực hiện |
|---|---|
| Tổng quan | Trang rỗng và có kết quả thật; KPI, phân bố, các phiên/cảnh báo; Dark/Light, sidebar thu gọn và cửa sổ1000px |
| Phân tích file | Hộp mở file ở hai theme chọn được file thật; drag/drop CSV hợp đồng; phân tích AWID demo1.000 dòng và PCAP16 frame; tiến độ/kết quả, cảnh báo thông tin hạn chế, tìm kiếm và phân trang |
| Giám sát Wi-Fi | Mở trang giữ idle, validation Start thiếu adapter bị chặn; upload và Replay capture16 frame hoàn tất; backend Start/Stop/cleanup kiểm tra phần mềm. Không thu Live vật lý |
| Cảnh báo | Danh sách/lọc; review sự kiện đã sinh từ dataset, lưu trạng thái investigating qua API; hợp đồng form giữ trạng thái đã lưu và ghi chú đang nhập khi refresh |
| Lịch sử | Tìm/lọc backend, trạng thái rỗng/có dữ liệu; tên file tra từ phiên thực với cache tối đa200 phiên; phân trang và sort |
| Mô hình AI | Metadata/schema từ API; báo cáo dataset local chỉ hiện khi khớp hash; bảng per-class; các ảnh lịch sử được tách tab và co theo cửa sổ |
| Báo cáo | Tạo CSV từ phiên hoàn tất, lưu ra D: và kiểm tra cột; tạo PDF thật khi capability sẵn sàng, kiểm tra chữ ký PDF; scope PDF bị giới hạn đúng API |
| Cài đặt | Chuyển theme, cỡ chữ, PUT/GET số dòng/trang; số dung lượng và quota lấy từ backend; không đổi model |
| Hồi quy backend | Inference/CLI parity, file/API, bảo mật, DB/retention/quota, WebSocket, frontend tương thích, streaming/threats/finalization và Wi-Fi association theo các hợp đồng hiện có |

Kết quả cuối: **331 passed,2 skipped,1 deselected**, không lỗi ở ba nhóm được chấp nhận. Hai skip yêu cầu đầu vào đối chứng riêng; bài native Tkinter tổng hợp được bỏ chọn vì launcher đã dùng Qt, các bài client/runtime tương thích vẫn chạy. Không cộng các lần chạy lặp vào tổng. Xem verification-summary.json (cục bộ, `work/soc-redesign-20261212-154231/verification-summary.json`), XML/log/exit `backend-analysis-release`, `services-release`, `desktop-complete` trong cùng thư mục.

Visual acceptance (cục bộ, `work/soc-redesign-20261212-154231/visual-acceptance.json`) ghi workflow, tên ảnh, lỗi callback/request, đóng sạch, SHA-256 và tài nguyên. Ảnh được lấy bằng `window.grab()`/`dialog.grab()` trên cửa sổ thuộc probe, không chụp theo tọa độ desktop không xác minh. Runtime kiểm tra tách khỏi runtime sử dụng. Source inventory/AST bao phủ84 file Python trong root/backend/desktop/scripts/tests; đây không phải chứng nhận kiểm toán bảo mật độc lập từng dòng.

Các lỗi phát hiện và sửa qua kiểm tra gồm: tên hàm tìm trang trùng `QWidget.palette()`, màu/vùng chọn/icon của hộp file, sidebar thư mục hẹp, mũi tên spinbox mặc định tối, chữ trạng thái giữ màu theme trước, cột cuối biểu đồ bị cắt, nhãn thời gian dài, tên file lịch sử trống và ảnh model gây cuộn ngang. Form review tải đúng trạng thái/mức độ đã lưu và giữ nội dung chưa lưu khi làm mới nền.

Các lượt harness lỗi ban đầu vẫn giữ log và không được tính PASS. Polling đã chuyển sang `processEvents()` với nhường thời gian cho thread Python; test file picker chờ model thư mục và đặt tên file trước Accept. Kiểm tra hash nguồn dùng cùng cách chuẩn hóa newline khi đối chiếu inventory ban đầu; hash artifact luôn trên byte gốc.

## Tài nguyên và giới hạn

Đo kích thước logical ở D: cho ứng dụng + `.venv` + model + runtime + docs/tests khoảng491.55MiB; TShark/Dumpcap hiện có khoảng280MiB riêng. Qt Essentials/binding bổ sung khoảng214MiB cài đặt; cache hai wheel khoảng79,4MiB, tương đương83,2MB tải về, đều trên D:. Không thêm Qt Addons/WebEngine, Node.js hoặc môi trường Python mới. Dataset hiện có, bản lồng trùng và `.git` được loại khỏi phạm vi dung lượng cài đặt; cache/temp/evidence ghi riêng trong JSON.

RAM đỉnh lấy mẫu của lượt cuối **433.61MiB**, CPU **16.812s/37.818s wall**. Bản app đang mở đo idle **380.08MiB** trong khoảng3giây, CPU khoảng1.55% một lõi trong cửa sổ đo. Chi tiết ở `visual-acceptance.json` và `launcher-check.json`: lấy mẫu RSS mỗi50ms trên tiến trình GUI + backend local sau khi tạo cửa sổ, không bao gồm tiến trình TShark con hoặc startup peak trước đó. Đây là workload file nhỏ, thao tác UI và Replay, không phải benchmark hiệu năng với mọi đầu vào. Qt có tăng dung lượng/RAM so với Tkinter; không tuyên bố chi phí bằng không hoặc mọi điều kiện đều đạt mục tiêu tài nguyên.

Theme/cỡ chữ và cấu hình QFileDialog lưu trên D: trong runtime; TEMP/TMP/pip cache và bytecode policy theo launcher. Python nền đã có tại C: vẫn được đọc, không tải/cài/chuyển Python vào C: trong đợt này.

Hai artifact giữ nguyên SHA-256:

- Model: `96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9`.
- Schema: `44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88`.

AWID demo là dữ liệu benchmark mirror, chưa xác minh độc lập nguồn/overlap; PCAP công khai không có nhãn đối chứng. Sự kiện tạo từ chúng không phải bằng chứng tấn công mạng hiện tại. Independent evaluation, parity PCAP/AWID cùng frame, Linux desktop và Live trên phần cứng thực vẫn chưa được nghiệm thu. Thiết kế giao diện không thay đổi các giới hạn AI này.

## Ảnh và cách dùng

Ảnh kiểm thử giao diện sáng, tối, chọn file, Replay và cửa sổ hẹp được lưu trên máy thử nghiệm trong `work/soc-redesign-20261212-154231/`. Kho mã nguồn không kèm thư mục bằng chứng này.

Mở `start.bat` và xem [hướng dẫn thao tác từng trang](DESKTOP_GUIDE.md).
