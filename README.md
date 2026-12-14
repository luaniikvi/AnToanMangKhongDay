# WiFi Sentinel AI

Ứng dụng phân tích Wi-Fi local bằng Python/FastAPI và model LightGBM có sẵn (AWID 2 / AWID-CLS-R). HTML/CSS/JavaScript và Chart.js được phục vụ cùng backend, không cần build frontend, GPU hoặc API key.

## Desktop Windows

Chạy `start.bat` để mở giao diện SOC PySide6 gồm tám trang. Trong **Phân tích file**, chọn CSV AWID 2 hoặc PCAP/PCAPNG Wi-Fi tương thích rồi bấm **Bắt đầu phân tích**. Với CSV có nhãn, mở **Sai số AI** và nhấp đúp vào một dòng để xem đóng góp của từng đặc trưng. Chọn **Xem gói tin và điểm phát Wi-Fi** để kiểm tra thông tin khung khi có dữ liệu phù hợp.

## Cấu trúc trên Git

```text
backend/              API, inference, CSV/PCAP, Live/Replay, SQLite, giao diện
saved_models/         2 pickle gốc, metadata và 2 ảnh Model Insights
desktop/              Giao diện SOC Windows và tài nguyên Qt
scripts/desktop.py    Launcher desktop
scripts/serve.py      Launcher backend Windows/Linux
scripts/evaluate_model.py  Tái lập đánh giá trên tập giữ lại (mới)
BAO_CAO_DO_AN.md      Báo cáo đồ án đầy đủ: phương pháp, kiến trúc, kết quả
file_manager.py       Nạp model và tiền xử lý gốc, backend dùng trực tiếp
main.py               CLI gốc (chỉ dùng --predict khi inference)
model.py              Module tương thích CLI gốc
wifi_ids_pipeline.py  Pipeline CLI gốc
requirements.txt      Dependency chạy ứng dụng
start.bat             Launcher Windows
HUONG_DAN_CHAY.md     Hướng dẫn chạy từng bước: chạy, đánh giá, giải thích, cài môi trường
README.md             Cài đặt, sử dụng, giới hạn và Git
.gitattributes        Giữ nguyên byte thư viện vendor
.gitignore            Loại file local khỏi Git
```

Giữ các thư mục con trong `backend/`, đặc biệt `core/data/awid2_schema.json`, static/vendor, font, giấy phép và provenance. Cả 5 file `saved_models/` phục vụ inference hoặc trang Model Insights. Các module CLI gốc được giữ để bảo toàn hành vi cũ.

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
3. PCAP/PCAPNG cần TShark tương thích mapping và capture Wi-Fi 802.11/Radiotap. Ethernet/IP thông thường không tương thích. Backend chấp nhận TShark 4.4.x, 4.6.x hoặc 5.0.x khi đủ trường và đúng kiểu dữ liệu AWID. Có thể truyền đường dẫn bằng `start.bat --tshark "C:\duong-dan\tshark.exe"`.
4. Replay dùng PCAP/PCAPNG có timestamp. CSV chỉ phân tích Offline. Nguồn Offline, Replay và Live được ghi riêng trên giao diện/lưu trữ/report.
5. Live cần thêm Dumpcap, Npcap trên Windows, adapter/driver và quyền thu raw 802.11 thực sự. Chọn thiết bị và mạng được phép, đọc chẩn đoán, xác nhận quyền giám sát rồi nhấn Start. Chỉ thu thụ động; không injection/jamming/disconnect. Monitor mode có thể ngắt kết nối adapter; kiểm tra khôi phục sau Stop.
6. Xem Alerts/History, lọc/phân trang và review sự kiện; xuất CSV hoặc PDF trong Reports. PDF cần ReportLab/font Unicode phù hợp; xem capability trong UI. Không tạo cảnh báo giả để demo.

Ô tần số Live chỉ đối chiếu frame, không tự đặt/đảo kênh. Tự đọc BSSID hỗ trợ Windows; Linux cần nhập thủ công và kiểm tra kênh/trạng thái adapter. Cài/đổi driver hoặc Npcap là thao tác riêng do người dùng chủ động, không nâng quyền toàn bộ ứng dụng. Thành công Offline/Replay không xác nhận Live hoạt động.

## Giải thích quyết định của AI (TreeSHAP)

Bản web hiển thị tối đa **24 gói tin bất thường thật** (score ≥ 0.80) và tính **TreeSHAP chính xác** cho từng gói. Giá trị Shapley thoả mãn `Σ đóng góp + giá trị nền = margin` của lớp được dự đoán, nên phần giải thích kiểm chứng được bằng số học chứ không phải hình minh hoạ.

- Đơn vị là **log-odds margin**, không phải xác suất; UI luôn ghi rõ điều này.
- TreeSHAP tốn ~100× `predict_proba` (≈6.5 ms/dòng), nên chỉ chạy cho cửa sổ mẫu có giới hạn, không chạy cho mọi gói.
- Tên đặc trưng lấy từ schema AWID đã đối chiếu chỉ số, không suy đoán từ `feat_N`.
- Mẫu được chọn cân bằng giữa Flooding / Impersonation / Injection để không bị một lớp chiếm hết.
- Xem tại *Phân tích & phát hiện AI* → "Vì sao AI kết luận như vậy?" sau khi phiên hoàn tất, hoặc `GET /api/analysis/jobs/{id}/explanations`.

## Đánh giá trên tập giữ lại

Model đóng băng được đánh giá lại từ tập test chưa từng dùng để train:

```powershell
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py
```

Báo cáo gồm ma trận nhầm lẫn 4×4, precision/recall/F1 từng lớp, accuracy, macro/weighted F1, balanced accuracy, **expected calibration error (ECE)**, **threshold sweep** (precision/recall/FPR theo ngưỡng) và **robustness** (accuracy khi xoá ngẫu nhiên đặc trưng, mô phỏng capture thiếu trường). JSON ghi vào `work/evaluation.json`.

Số liệu tham chiếu đo trên máy này (120.000 dòng test, seed 4242):

| Chỉ số | Giá trị |
|---|---|
| Accuracy | 98.26% |
| Macro F1 | 89.67% |
| Balanced accuracy | 86.94% |
| ECE | 0.0154 |
| Flooding recall | 64.6% — điểm yếu cần nêu rõ |

Ngưỡng 0.90 cho precision 96.1%, recall 72.9%, FPR 0.25%. Xoá 50% giá trị đặc trưng vẫn giữ accuracy 92.9%: model không phụ thuộc một trường duy nhất.

Đây là **đánh giá học thuật trên AWID 2** (testbed WEP), không phải độ chính xác trên mạng WPA2/WPA3 thực tế. Trang *Mô hình AI* hiển thị cùng số liệu này kèm playbook phòng thủ.

## Playbook phòng thủ và ATT&CK

`GET /api/playbooks` trả về cho mỗi lớp: dấu hiệu cần đối chiếu, việc cần làm theo thứ tự, kỹ thuật ATT&CK liên hệ, nguyên nhân dương tính giả thường gặp và nguồn công khai (NIST SP 800-153/97, CISA, IEEE 802.11w). Ánh xạ nhãn → ATT&CK là **diễn giải của ứng dụng** để tạo ngữ cảnh vận hành, không phải kết luận classifier đã quan sát một khai thác.

## Giới hạn và lỗi thường gặp

- Model chỉ phân loại Normal, Flooding, Impersonation, Injection theo schema AWID 2; không tự tương thích AWID3 hoặc mọi lưu lượng Wi-Fi. Score chưa hiệu chỉnh thành xác suất bị tấn công; cảnh báo cần được xem xét.
- Chưa có dữ liệu độc lập phù hợp và bản Git không kèm AWID Test. Metadata/ảnh là kết quả lịch sử, không phải độ chính xác trên mạng của người dùng. Fixture/mock chỉ kiểm tra hợp đồng phần mềm; đối chiếu mapping với dữ liệu thực và nghiệm thu Live vẫn cần bằng chứng riêng.
- Thiếu `.venv`: tạo môi trường theo hướng dẫn trên. Thiếu model: khôi phục artifact gốc, không train lại. Sai phiên bản TShark/link type: dùng công cụ/capture phù hợp, không đổi đuôi Ethernet để giả Wi-Fi.
- Không có traffic: đọc chẩn đoán về công cụ, driver, quyền, kênh và link type; không tự kết luận nguyên nhân. Capture chỉ bắt đầu sau Start có ủy quyền.
- Cổng/runtime đang dùng: dừng phiên của mình hoặc dùng runtime/cổng khác; không xóa lock hay kết thúc tiến trình lạ. Lỗi backend: xem cửa sổ server.
- SQLite có mục tiêu 200 MiB kể cả WAL/SHM; capture có cap 500 MiB, report 100 MiB. Upload mặc định CSV 32 MiB/capture 64 MiB. Quản lý dung lượng trong Settings; không đưa dữ liệu riêng tư lên Git.

## File local và cách ignore

`.venv/`, cache Python/editor, `.env`/khóa bí mật, dataset, `work/`, `runtime/`, capture, database, log, uploads/reports và project trùng không thuộc source phân phối. Dependency phải cài trên máy mới; dữ liệu vận hành được tạo khi chạy.

Bản Git bỏ qua `tests/`, phần lớn `docs/`, AGENTS/PROGRESS/PROJECT_PLAN/FINAL_AUDIT, requirements dành cho dev/tham chiếu và các script kiểm thử/phân tích/demo phụ. Các file này vẫn giữ local để phát triển, không bắt buộc để chạy ứng dụng. Clone tối giản không kèm bộ kiểm thử hoặc lịch sử audit chi tiết.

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
