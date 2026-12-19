# WiFi Sentinel AI 0.8.0

Công cụ giám sát thụ động cho đồ án An toàn mạng không dây và di động. Giao diện PySide6 và web dùng chung FastAPI, SQLite và bộ phân tích. Chỉ sử dụng với dữ liệu, mạng và thiết bị được cấp quyền.

- **Wi-Fi** đọc khung IEEE 802.11 và Radiotap bằng TShark. LightGBM AWID 2 dùng 67 đặc trưng (59 của AWID + 8 dẫn xuất từ địa chỉ MAC) và bốn lớp. Có thể xem đóng góp TreeSHAP, thông tin quảng bá bảo mật và phạm vi đọc được.
- **Mạng** phân tích Ethernet, IPv4, IPv6, TCP, UDP, ICMP, ARP, DNS, luồng hai chiều, thiết bị gửi và liên kết quan sát được. 13 quy tắc vẫn chạy khi Network AI ở trạng thái `untrained`.
- **Tự nhận diện** kết hợp hai nhánh khi có đủ dữ liệu. Frame quản lý không cần IP. Dữ liệu IP không được chuyển vào AWID. Mã hóa ứng dụng vẫn giới hạn khả năng quan sát sau khi giải mã Wi-Fi.

## Bắt đầu

Trên desktop, bắt đầu ở **Tổng quan**. Bấm **AI đánh dấu** để xem những dòng bất thường còn lưu, chọn dòng rồi nhấn Enter để đọc giải thích. Esc trở về dòng cũ. Nếu chỉ còn số tổng hợp, mở **Phiên hoàn tất** để xem phạm vi của từng phiên. Xem [bàn giao chín màn hình, kết quả kiểm thử và giới hạn](DESKTOP_HANDOVER.md).

Trên Windows dùng `start.bat`. Trên Kali dùng `.venv/bin/python -B scripts/desktop.py` hoặc `.venv/bin/python -B scripts/serve.py --open-browser`. Chỉ chạy một dịch vụ cho mỗi thư mục dữ liệu. Xem [cài đặt](HUONG_DAN_CHAY.md) và [kịch bản trình diễn ngoại tuyến](DEMO_GUIDE.md).

Mở **Phân tích tệp**, chọn hoặc kéo thả CSV, PCAP hay PCAPNG. Xem **Kiểm tra tương thích** và **Bảng đặc trưng** rồi bấm **Bắt đầu phân tích**. Ứng dụng tự nhận diện CSV và sắp đúng 67 đầu vào. Xem [quy tắc nhập và giới hạn](FILE_ANALYSIS.md). Chọn phiên trong **Lưu lượng mạng** để tra gói, luồng, DNS, ARP, thiết bị, liên kết, cảnh báo và nhóm sự kiện. Mở **Bảo mật Wi-Fi** để xem SSID, BSSID, AKM, cipher, PMF và khuyến nghị. Chỉ dùng khóa TK hợp lệ của đúng cặp AP và thiết bị thử nghiệm cho một tệp ngoại tuyến trên Linux.

Trong **Lịch sử dự đoán** và **Cảnh báo**, ô tìm kiếm đầu trang áp dụng cho toàn bộ kết quả còn lưu. Chọn nguồn, nhãn hoặc trạng thái để lọc ngay. Mở **Thời gian và lọc trong trang** để giới hạn ngày giờ. Nhấn **Ctrl+F** để tìm riêng trong các dòng đã tải. Khi thu gọn, dòng **Lọc thêm · đang dùng** cho biết vẫn có điều kiện bổ sung.

Để trình chiếu, chọn **Đưa mẫu vào báo cáo** trong hộp thoại giải thích, đối chiếu phiên và nguồn tại **Báo cáo**, rồi chọn **Tóm tắt AI**. Tùy chọn ẩn tên tệp và định danh mạng giữ lại mã phiên và thời gian. Phiên chỉ có TCP/IP dùng **Tóm tắt mạng**.

## Hai định dạng CSV

| Định dạng trong Báo cáo | Nội dung | Cách dùng |
|---|---|---|
| **CSV dữ liệu phân tích** | Đúng 67 tên kỹ thuật theo thứ tự trong `model_features.pkl`. UTF-8, dấu phẩy, CRLF, dấu chấm thập phân, tối đa 9 chữ số có nghĩa cho float32, `?` cho giá trị thiếu. | Tải tệp có `AWID67` trong tên rồi mở trực tiếp trong **Phân tích tệp**. Giữ nguyên mô hình và ngưỡng để đối chiếu. |
| **CSV báo cáo** | UTF-8 BOM, tiêu đề dễ đọc, nhóm thống kê, chi tiết hoặc cảnh báo. Có bảo vệ công thức bảng tính. | Xem bằng Excel hoặc công cụ thống kê. Ứng dụng từ chối khi dùng làm đầu vào AI. |

CSV dữ liệu lấy vector thực sự đã đưa vào mô hình, theo thứ tự khung Wi-Fi hợp lệ. Tệp không chứa nhãn chuẩn, dự đoán, payload hay các cột IP bổ sung. Nhập lại cho phép tái lập phân loại AWID. Để phân tích lại DNS, thời gian, cảnh báo theo cửa sổ thời gian hoặc nguồn gói, cần bản capture gốc. Phiên chỉ có Ethernet/IP hoặc lịch sử cũ thiếu vector không thể xuất CSV này. Khi vượt giới hạn tải CSV, ứng dụng từ chối và hủy tệp tạm.

## Tài liệu kỹ thuật

[Kiến trúc](ARCHITECTURE.md) · [Phân tích mạng và phạm vi giải mã](NETWORK_ANALYSIS.md) · [DNS](DNS_ANALYSIS.md) · [Quy tắc](DETECTION_RULES.md) · [Huấn luyện và đánh giá AI](AI_MODEL_GUIDE.md) · [Bảng kiểm thử](TESTING_REPORT.md) · [Các tệp thay đổi](CHANGELOG.md)

## Cấu trúc mã nguồn

| Thư mục hoặc tệp | Vai trò |
|---|---|
| `desktop/qt_app.py`, `desktop/qt_pages.py` | Cửa sổ Qt, điều hướng, tác vụ nền và danh sách chín trang |
| `desktop/sample_view.py`, `desktop/model_view.py`, `desktop/reports.py`, `desktop/settings.py` | Hộp thoại TreeSHAP, đánh giá mô hình, chọn phiên xuất và thiết lập |
| `desktop/inspection.py`, `desktop/wireless.py`, `desktop/network.py` | Phân tích tệp, giải thích từng mẫu, giám sát mạng, Live và Replay |
| `desktop/design.py`, `desktop/qt_base.py`, `desktop/presentation.py` | Thành phần giao diện, bảng, biểu đồ, phân trang và cách hiển thị dữ liệu |
| `backend/app/static/` | Giao diện web, CSS, JavaScript và thư viện đi kèm |
| `backend/app/main.py`, `backend/app/api/` | Vòng đời FastAPI, API HTTP, WebSocket và kiểm tra đầu vào |
| `backend/app/services/`, `backend/app/database/` | Điều phối tác vụ, dữ liệu phiên, báo cáo, lưu trữ và truy vấn SQLite |
| `backend/app/core/` | Đọc CSV/PCAP, xác thực đặc trưng, suy luận LightGBM, giải thích TreeSHAP và đánh giá |
| `file_manager.py` | Đọc dữ liệu AWID theo lô, chuyển đổi số, quản lý cache và nạp mô hình |
| `training/model.py`, `training/pipeline.py` | Cấu hình mô hình, checkpoint, huấn luyện và dự đoán từ CLI `main.py` |
| `scripts/`, `start.bat` | Khởi chạy Qt và web, đánh giá mô hình chỉ đọc, đóng gói Windows |
| `saved_models/` | Hai tệp mô hình và đặc trưng, metadata cùng hai biểu đồ đã lưu |
| `tests/` | Kiểm thử dữ liệu AWID, giao diện Qt và điều khiển Wi-Fi mô phỏng |

Giữ nguyên `backend/app/core/data/awid2_schema.json`, thư viện trong `static/vendor/`, font, giấy phép và các tệp trong `saved_models/`. Qt và web dùng chung cấu hình ở `backend/app/server_config.py`. Mã huấn luyện chỉ được nạp khi chạy CLI. Các lệnh khởi chạy và đánh giá được mô tả trong [hướng dẫn chạy](HUONG_DAN_CHAY.md).

## Kiểm thử

Từ thư mục gốc, dùng Python trong môi trường đã cài `requirements.txt` để chạy `python -B -m unittest discover -s tests -v`. Các bài kiểm thử Qt mặc định dùng nền tảng `offscreen`. Kiểm thử thiết bị dùng dữ liệu mô phỏng. Bài đọc gói tin ngoại tuyến sẽ bỏ qua nếu máy chưa có TShark.

## Cài mới trên Windows

Cần Python 3.13 phù hợp với model. Mở PowerShell tại nơi muốn lưu project:

```powershell
git clone --branch main --single-branch https://github.com/luaniikvi/AnToanMangKhongDay.git
cd AnToanMangKhongDay
$env:TEMP = "$PWD\work\install-temp"
$env:TMP = $env:TEMP
$env:PIP_CACHE_DIR = "$PWD\work\pip-cache"
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\start.bat
```

Nếu đã có `.venv` từ bản web, cập nhật thư viện theo `requirements.txt` để có PySide6. Desktop tự chọn cổng loopback và dùng hai luồng inference. Dừng Live/Replay bằng **Stop**, chờ trạng thái inactive rồi đóng cửa sổ để dừng dịch vụ.

Để mở riêng **bản web** tại http://127.0.0.1:8000/, chạy `.\.venv\Scripts\python.exe -B scripts\serve.py --open-browser`. Dừng bằng Ctrl+C trong cửa sổ server. Không chạy hai phiên dùng chung `runtime/`. Xem thêm [hướng dẫn chạy](HUONG_DAN_CHAY.md).

Không cần dataset huấn luyện để khởi động. Không chạy `main.py` mặc định hoặc `--eval-only` vì có thể train/ghi lại artifact. Giữ nguyên hai pickle tin cậy, không train để thay model khi gặp lỗi môi trường.

## Linux

Tại thư mục dự án trên Linux, tạo môi trường riêng và cài các gói sau.

```bash
mkdir -p work/server-temp work/pip-cache
export TMPDIR="$PWD/work/server-temp"
export PIP_CACHE_DIR="$PWD/work/pip-cache"
export PYTHONDONTWRITEBYTECODE=1
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -B scripts/serve.py
```

Mở cùng địa chỉ localhost cho bản web. Kiểm tra thư viện, model và khả năng thu trên máy đích.

Nút chuyển chế độ USB Wi-Fi có trong **ứng dụng desktop** trên Linux. Trên Kali, cần `iw`, `ip`, NetworkManager với `nmcli` và `pkexec` với hộp xác thực Polkit. Cài tệp hỗ trợ một lần từ mã nguồn tin cậy và cài lại khi tệp này thay đổi. Mở ứng dụng bằng tài khoản thường.

```bash
sudo install -D -o root -g root -m 0755 desktop/wifi_mode_helper.py /usr/local/libexec/wifi-sentinel-mode
.venv/bin/python scripts/desktop.py
```

Polkit xác thực riêng thao tác đổi chế độ. Nút chỉ tác động đến USB được chọn, giữ nguyên tên thiết bị và để NetworkManager tiếp tục chạy. Dừng Live hoặc Replay trước khi đổi chế độ. Nếu USB đang kết nối Wi-Fi, hãy ngắt kết nối của USB trước khi chuyển sang Monitor.

## Sử dụng và demo

1. Kiểm tra mô hình Wi-Fi và trạng thái riêng của Network AI ở trang **Mô hình AI**. Thông tin huấn luyện AWID đi kèm là kết quả lịch sử.
2. CSV có thể là AWID 2 với 154/155 cột, 67 đặc trưng có tiêu đề hoặc trường kỹ thuật TShark 802.11 đã xác minh. Cột `class` dùng riêng cho đánh giá. Bảng tóm tắt Wireshark thiếu trường kỹ thuật sẽ bị từ chối.
3. TShark đối chiếu các trường khả dụng trước khi đọc PCAP/PCAPNG. Với AWID cần dòng phiên bản tương thích và đúng kiểu dữ liệu. Có thể chỉ định đường dẫn qua `start.bat --tshark "C:\Program Files\Wireshark\tshark.exe"`.
4. Replay đọc bản ghi theo thời gian nguồn. CSV chỉ phân tích ngoại tuyến. Live trong chế độ mạng dùng Dumpcap trên interface được phép, không yêu cầu Monitor. Live raw 802.11 cần driver, adapter và BSSID tương thích. Trên Windows cần Npcap để thu trực tiếp.
5. Tại **Báo cáo**, chọn PDF phân tích, Excel, CSV báo cáo hoặc CSV dữ liệu phân tích. Các bảng có giới hạn lưu. Đối chiếu số hàng giữ lại trước khi suy rộng từ mẫu.

Trong ứng dụng desktop, vào **Giám sát mạng → Đọc mạng & thiết bị → Mạng Wi-Fi**. Trên Windows, ứng dụng hiển thị Wi-Fi đang kết nối. Trên Linux, nút này đọc thiết bị thu và danh sách mạng riêng biệt.

1. Khi USB ở **Managed** và NetworkManager đang chạy, bấm **Đọc mạng & thiết bị** rồi bấm vào dòng Wi-Fi của bạn. Mỗi điểm phát có BSSID riêng, kể cả khi trùng tên. Cuộn chuột hoặc rê qua dòng khác vẫn giữ lựa chọn. Bấm vào dòng khác để đổi, hoặc bấm dòng đầu để bỏ chọn.
2. Kiểm tra **Thiết bị thu** rồi bấm **Chuyển sang Monitor**. Nếu có tần số từ danh sách, nút chuyển USB đến kênh đó một lần. Kiểm tra kênh hiển thị sau khi chuyển. Đổi chế độ không tự khởi động Live.
3. Bấm **Về Managed** để NetworkManager quản lý lại USB và cập nhật danh sách. Nếu mở ứng dụng khi USB đã ở Monitor, bấm **Đọc mạng & thiết bị** để tìm USB trước. Dòng **Lần đọc trước** là lựa chọn lưu trong bộ nhớ, có thể chưa được xác nhận trong lần đọc mới.

Chọn mạng sẽ điền BSSID và tần số nếu có. Bạn vẫn có thể nhập BSSID thủ công. Ô tần số Live chỉ dùng để đối chiếu khung đã thu. Chỉnh ô này không đổi kênh USB. Các phiên Live trước nằm trong **Lịch sử kết quả**. Thành công Offline/Replay không xác nhận Live hoạt động.

## Giải thích quyết định của AI (TreeSHAP)

Bản web hiển thị tối đa **24 gói tin bất thường thật** (score ≥ 0.80) và tính **TreeSHAP chính xác** cho từng gói. Giá trị Shapley thoả mãn `Σ đóng góp + giá trị nền = margin` của lớp được dự đoán, nên phần giải thích kiểm chứng được bằng số học chứ không phải hình minh hoạ.

- Đơn vị là **log-odds margin**, không phải xác suất; UI luôn ghi rõ điều này.
- TreeSHAP được tính cho một số mẫu có giới hạn hoặc theo yêu cầu để giảm chi phí.
- Tên đặc trưng lấy từ schema AWID đã đối chiếu chỉ số, không suy đoán từ `feat_N`.
- Mẫu được chọn cân bằng giữa Flooding / Impersonation / Injection để không bị một lớp chiếm hết.
- Xem tại *Phân tích & phát hiện AI* → "Vì sao AI kết luận như vậy?" sau khi phiên hoàn tất, hoặc `GET /api/analysis/jobs/{id}/explanations`.

## Đánh giá trên tập giữ lại

Khi có tập AWID Test đã tiền xử lý và xác minh độc lập, dùng lệnh chỉ đọc sau.

```powershell
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py
```

Báo cáo gồm ma trận nhầm lẫn 4×4, precision/recall/F1 từng lớp, accuracy, macro/weighted F1, balanced accuracy, **expected calibration error (ECE)**, **threshold sweep** (precision/recall/FPR theo ngưỡng) và **robustness** (accuracy khi xoá ngẫu nhiên đặc trưng, mô phỏng capture thiếu trường). JSON ghi vào `work/evaluation.json`.

Máy kiểm thử hiện không có tập AWID Test. Nếu thiếu cache, API báo `evaluation_unavailable`. Không suy rộng số liệu huấn luyện lịch sử trên AWID 2 sang mạng WPA2/WPA3. Xem phạm vi đánh giá trong [bảng kiểm](TESTING_REPORT.md).

## Playbook phòng thủ và ATT&CK

`GET /api/playbooks` trả về cho mỗi lớp: dấu hiệu cần đối chiếu, việc cần làm theo thứ tự, kỹ thuật ATT&CK liên hệ, nguyên nhân dương tính giả thường gặp và nguồn công khai (NIST SP 800-153/97, CISA, IEEE 802.11w). Ánh xạ nhãn → ATT&CK là **diễn giải của ứng dụng** để tạo ngữ cảnh vận hành, không phải kết luận classifier đã quan sát một khai thác.

## Giới hạn và lỗi thường gặp

- Model chỉ phân loại Normal, Flooding, Impersonation, Injection theo schema AWID 2; không tự tương thích AWID3 hoặc mọi lưu lượng Wi-Fi. Score chưa hiệu chỉnh thành xác suất bị tấn công; cảnh báo cần được xem xét.
- Chưa có dữ liệu độc lập phù hợp và bản Git không kèm AWID Test. Metadata/ảnh là kết quả lịch sử, không phải độ chính xác trên mạng của người dùng. Fixture/mock chỉ kiểm tra hợp đồng phần mềm; đối chiếu mapping với dữ liệu thực và nghiệm thu Live vẫn cần bằng chứng riêng.
- Thiếu `.venv`: tạo môi trường theo hướng dẫn trên. Thiếu model: khôi phục artifact gốc, không train lại. Sai phiên bản TShark/link type: dùng công cụ/capture phù hợp, không đổi đuôi Ethernet để giả Wi-Fi.
- Không có traffic: đọc chẩn đoán về công cụ, driver, quyền, kênh và link type; không tự kết luận nguyên nhân. Capture chỉ bắt đầu sau Start có ủy quyền.
- Cổng/runtime đang dùng: dừng phiên của mình hoặc dùng runtime/cổng khác; không xóa lock hay kết thúc tiến trình lạ. Lỗi backend: xem cửa sổ server.
- Mỗi CSV tối đa 384 MiB theo mặc định. Biến `WIFI_SENTINEL_CSV_MIB` nhận số nguyên từ 1 đến 512. Mỗi capture tối đa 64 MiB. Ngân sách lưu trữ là 512 MiB cho CSV tạm, 200 MiB cho SQLite kể cả WAL/SHM, 500 MiB cho capture và 100 MiB cho báo cáo. Không đưa dữ liệu riêng tư lên Git.

## File local và cách ignore

`.venv/`, cache Python/editor, `.env`/khóa bí mật, dataset, `work/`, `runtime/`, capture, database, log, uploads/reports và project trùng không thuộc source phân phối. Dependency phải cài trên máy mới; dữ liệu vận hành được tạo khi chạy.

Mã kiểm thử, script khởi chạy và công cụ đóng gói được quản lý cùng mã nguồn. Bản phân phối Windows tạo trong `dist/` được bỏ qua.

Kiểm tra `git status --short` trước khi chia sẻ mã nguồn. Giữ bí mật khóa, dữ liệu gói, địa chỉ, tên miền và các tệp xuất của từng phiên.
