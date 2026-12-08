# WiFi Sentinel AI

Ứng dụng phân tích Wi-Fi local bằng Python/FastAPI và model LightGBM có sẵn (AWID 2 / AWID-CLS-R). HTML/CSS/JavaScript và Chart.js được phục vụ cùng backend, không cần build frontend, GPU hoặc API key.

## Cấu trúc tối giản trên Git

```text
backend/              API, inference, CSV/PCAP, Live/Replay, SQLite, giao diện
saved_models/         2 pickle gốc, metadata và 2 ảnh Model Insights
scripts/serve.py      Launcher backend Windows/Linux
file_manager.py       Nạp model và tiền xử lý gốc, backend dùng trực tiếp
main.py               CLI gốc (chỉ dùng --predict khi inference)
model.py              Module tương thích CLI gốc
wifi_ids_pipeline.py  Pipeline CLI gốc
requirements.txt      Dependency chạy ứng dụng
start.bat             Launcher Windows
README.md             Cài đặt, sử dụng, giới hạn và Git
.gitattributes        Giữ nguyên byte thư viện vendor
.gitignore            Loại file local khỏi Git
```

Giữ các thư mục con trong `backend/`, đặc biệt `core/data/awid2_schema.json`, static/vendor, font, giấy phép và provenance. Cả 5 file `saved_models/` phục vụ inference hoặc trang Model Insights. Các module CLI gốc được giữ để bảo toàn hành vi cũ.

## Cài mới trên Windows

Cần Python 3.13 phù hợp với model. Mở PowerShell tại nơi muốn lưu project:

```powershell
git clone --branch feature/wifi-Uiiiiiiii --single-branch https://github.com/luaniikvi/AnToanMangKhongDay.git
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

Nếu đã có môi trường hoạt động, chỉ chạy `start.bat`. Không chép `.venv` từ máy khác. Launcher mở trình duyệt khi backend sẵn sàng tại **http://127.0.0.1:8000/**, dùng một worker và hai luồng inference. `work/` và `runtime/` được tạo khi cần. Mặc định chỉ bind loopback; chưa triển khai làm dịch vụ công khai.

Dừng Live/Replay bằng Stop, chờ inactive rồi nhấn Ctrl+C trong cửa sổ server. Có thể dùng `start.bat --no-browser --port 8001`; không chạy hai server dùng chung runtime. Xem tham số bằng `start.bat --help`.

Không cần dataset huấn luyện để khởi động. Không chạy `main.py` mặc định hoặc `--eval-only` vì có thể train/ghi lại artifact. Giữ nguyên hai pickle tin cậy, không train để thay model khi gặp lỗi môi trường.

## Linux (chưa kiểm thử trực tiếp)

Clone cùng nhánh trên, vào root và tạo môi trường riêng; Npcap chỉ dành cho Windows:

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

Mở cùng địa chỉ localhost. Khả năng nạp thư viện/model và capture phải kiểm tra trên máy đích; chưa có xác nhận nghiệm thu Linux.

## Sử dụng và demo

1. Mở Dashboard, AI Model Insights và Settings; kiểm tra model có 75 đặc trưng/bốn lớp. Biểu đồ/metadata model là kết quả lịch sử.
2. Packet Analysis: upload CSV AWID 2 (154 cột, hoặc 155 khi có nhãn), hoặc 75 cột đúng schema model. Dùng dữ liệu tương thích do bạn cung cấp; dữ liệu thiếu hoàn toàn phải được báo insufficient data.
3. PCAP/PCAPNG cần TShark tương thích mapping và capture Wi-Fi 802.11/Radiotap. Ethernet/IP thông thường không tương thích. Mapping hiện yêu cầu TShark 5.0.x; 4.6.0 không được chấp nhận. Có thể truyền đường dẫn bằng `start.bat --tshark "C:\duong-dan\tshark.exe"`.
4. Replay dùng PCAP/PCAPNG có timestamp. CSV chỉ phân tích Offline. Nguồn Offline, Replay và Live được ghi riêng trên giao diện/lưu trữ/report.
5. Live cần thêm Dumpcap, Npcap trên Windows, adapter/driver và quyền thu raw 802.11 thực sự. Chọn thiết bị và mạng được phép, đọc chẩn đoán, xác nhận quyền giám sát rồi nhấn Start. Chỉ thu thụ động; không injection/jamming/disconnect. Monitor mode có thể ngắt kết nối adapter; kiểm tra khôi phục sau Stop.
6. Xem Alerts/History, lọc/phân trang và review sự kiện; xuất CSV hoặc PDF trong Reports. PDF cần ReportLab/font Unicode phù hợp; xem capability trong UI. Không tạo cảnh báo giả để demo.

Ô tần số Live chỉ đối chiếu frame, không tự đặt/đảo kênh. Tự đọc BSSID hỗ trợ Windows; Linux cần nhập thủ công và kiểm tra kênh/trạng thái adapter. Cài/đổi driver hoặc Npcap là thao tác riêng do người dùng chủ động, không nâng quyền toàn bộ ứng dụng. Thành công Offline/Replay không xác nhận Live hoạt động.

## Giới hạn và lỗi thường gặp

- Model chỉ phân loại Normal, Flooding, Impersonation, Injection theo schema AWID 2; không tự tương thích AWID3 hoặc mọi lưu lượng Wi-Fi. Score chưa hiệu chỉnh thành xác suất bị tấn công; cảnh báo cần được xem xét.
- Chưa có dữ liệu độc lập phù hợp và chưa tìm thấy AWID Test khả dụng trong project. Metadata/ảnh là kết quả lịch sử, không phải độ chính xác trên mạng của người dùng. Fixture/mock chỉ kiểm tra hợp đồng phần mềm; đối chiếu mapping với dữ liệu thực và nghiệm thu Live vẫn cần bằng chứng riêng.
- Thiếu `.venv`: tạo môi trường theo hướng dẫn trên. Thiếu model: khôi phục artifact gốc, không train lại. Sai phiên bản TShark/link type: dùng công cụ/capture phù hợp, không đổi đuôi Ethernet để giả Wi-Fi.
- Không có traffic: đọc chẩn đoán về công cụ, driver, quyền, kênh và link type; không tự kết luận nguyên nhân. Capture chỉ bắt đầu sau Start có ủy quyền.
- Cổng/runtime đang dùng: dừng phiên của mình hoặc dùng runtime/cổng khác; không xóa lock hay kết thúc tiến trình lạ. Lỗi backend: xem cửa sổ server.
- SQLite có mục tiêu 200 MiB kể cả WAL/SHM; capture có cap 500 MiB, report 100 MiB. Upload mặc định CSV 32 MiB/capture 64 MiB. Quản lý dung lượng trong Settings; không đưa dữ liệu riêng tư lên Git.

## File local và cách ignore

`.venv/`, cache Python/editor, `.env`/khóa bí mật, dataset, `work/`, `runtime/`, capture, database, log, uploads/reports và project trùng không thuộc source phân phối. Dependency phải cài trên máy mới; dữ liệu vận hành được tạo khi chạy.

Bản Git tối giản cũng bỏ theo dõi `tests/`, `docs/`, AGENTS/PROGRESS/PROJECT_PLAN/FINAL_AUDIT, requirements dành cho dev/tham chiếu và các script kiểm thử/phân tích/demo phụ. Các file này vẫn giữ local để phát triển, không bắt buộc để mở web app. Clone tối giản không kèm bộ kiểm thử hoặc lịch sử audit chi tiết.

`.gitignore` không tự gỡ file đã tracked. Khi thêm file local không cần chia sẻ, thêm đường dẫn vào `.gitignore`, rồi chạy:

```powershell
git rm --cached -- ten-file
# Hoặc với thư mục:
git rm -r --cached -- ten-thu-muc
git diff --cached --stat
git add .gitignore
git commit -m "Exclude local files from source distribution"
git push origin HEAD
```

Thay tên mẫu bằng đường dẫn thật. `--cached` giữ file trên máy. Không dùng `git add -f` cho dữ liệu đã ignore. Thao tác này chỉ gỡ khỏi phiên bản mới; file vẫn tồn tại trong lịch sử Git cũ.
