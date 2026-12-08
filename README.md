# WiFi Sentinel AI

Công cụ hỗ trợ phát hiện tấn công mạng Wi-Fi phục vụ đồ án, sử dụng model **LightGBM đã huấn luyện trên AWID 2 / AWID-CLS-R**. Ứng dụng ưu tiên Windows, xử lý dữ liệu trên máy và cung cấp giao diện SOC Dashboard.

Repository: [luaniikvi/AnToanMangKhongDay](https://github.com/luaniikvi/AnToanMangKhongDay).

## Trạng thái dự án

**Bản đang phát triển — cập nhật 07/12/2026.** Các mô-đun phần mềm đã được triển khai và có kiểm thử theo phạm vi ghi trong tài liệu. Live Monitoring đang ở giai đoạn thử nghiệm, cần nghiệm thu trên phần cứng và lưu lượng 802.11 thực tế phù hợp.

| Thành phần | Phạm vi hiện có |
|---|---|
| AI Inference Engine | Nạp model một lần, kiểm tra thứ tự 75 đặc trưng, dự đoán theo batch |
| CSV Analysis | CSV AWID 2 hoặc 75 cột đúng schema; xử lý theo chunk |
| PCAP / PCAPNG Analysis | Trích xuất qua TShark; yêu cầu capture Wi-Fi 802.11 / Radiotap tương thích |
| Live Monitoring | Thử nghiệm: nhận diện interface, chẩn đoán khả năng thu, Start/Stop và xử lý theo batch |
| Replay Mode | Phát lại PCAP/PCAPNG theo timestamp, có Start/Stop và điều chỉnh tốc độ |
| SOC Dashboard | Tám trang, biểu đồ, bảng dữ liệu và cập nhật qua WebSocket |
| Alerts / History | Tổng hợp sự kiện, hạn chế trùng lặp, review, tìm kiếm, lọc và phân trang |
| Reports / Settings | Xuất CSV, PDF tóm tắt khi có thư viện/font phù hợp; cấu hình ứng dụng |

Offline, Replay và Live được ghi nguồn riêng. Kết quả từ Replay hoặc kiểm thử phần mềm không được coi là bằng chứng Live thực tế. Danh sách giới hạn chi tiết nằm trong [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Công nghệ

- **Backend:** Python, FastAPI, Uvicorn, Pydantic, SQLite3 và WebSocket.
- **Frontend:** HTML5, CSS3, Vanilla JavaScript, Chart.js phục vụ từ máy local.
- **AI:** LightGBM có sẵn, không cần GPU hoặc API key dịch vụ AI bên ngoài.
- **Capture trên Windows:** TShark, Dumpcap và Npcap.

Không cần bước build frontend, Node.js, React, Docker, VMware hoặc Kali Linux để mở ứng dụng. Linux là phương án tương thích capture bổ sung.

## Khởi động trên Windows

Nếu project đã có môi trường `.venv` và model gốc:

```powershell
.\start.bat
```

Mở **http://127.0.0.1:8000/**. Launcher mở trình duyệt sau khi backend sẵn sàng. Dừng Live/Replay trước, sau đó nhấn **Ctrl+C** trong cửa sổ server để thoát.

Trên máy mới, làm theo [hướng dẫn cài đặt Windows](docs/INSTALL_WINDOWS.md) để tạo môi trường Python và cài `requirements.txt`. Không sao chép `.venv` từ máy khác. Môi trường đã kiểm thử dùng Python 3.13; phiên bản tham chiếu nằm trong `requirements-lock.txt`.

Ứng dụng dùng hai artifact tin cậy trong `saved_models/`:

- `wifi_ids_lgbm.pkl`: model đã huấn luyện.
- `model_features.pkl`: thứ tự 75 đặc trưng đầu vào.

Không cần dataset huấn luyện để khởi động ứng dụng. Launcher không tự train lại, tải dataset, cài driver hoặc bắt đầu thu gói. Ứng dụng mặc định chạy trên localhost; chưa cấu hình cho dịch vụ nhiều người dùng công khai trên Internet.

## Khởi động trên Linux

Lấy đúng nhánh ứng dụng hiện tại và tạo môi trường Python riêng trên Linux:

```bash
git clone --branch feature/wifi-sentinel-dashboard --single-branch https://github.com/luaniikvi/AnToanMangKhongDay.git
cd AnToanMangKhongDay
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -B scripts/serve.py
```

Mở **http://127.0.0.1:8000/**. Linux dùng `scripts/serve.py`, không dùng `start.bat`; không sao chép `.venv` từ Windows và không cần train lại model.

PCAP/Replay cần TShark; Live cần thêm Dumpcap, card/driver monitor mode và quyền thu phù hợp. **Npcap chỉ dành cho Windows.** Tự đọc mạng/BSSID hiện chỉ hỗ trợ Windows; trên Linux nhập BSSID thủ công, chuẩn bị đúng kênh và kiểm tra trạng thái adapter sau Stop.

**Chưa thực hiện kiểm thử trên máy Linux.** Các lệnh trên là hướng dẫn thiết lập theo mã nguồn hiện tại, không phải kết quả nghiệm thu Linux/Live. Xem [hướng dẫn cài đặt Linux](docs/INSTALL_LINUX.md) để kiểm tra dependency, công cụ capture và giới hạn hỗ trợ.

## Sử dụng dữ liệu

**CSV:** chọn file tương thích tại Packet Analysis. Dữ liệu AWID gốc có 154 cột đầu vào, hoặc 155 cột khi kèm nhãn; chế độ 75 cột yêu cầu đúng schema của model.

**PCAP/PCAPNG:** dùng capture 802.11 / Radiotap phù hợp. Máy phân tích không cần tự thu nếu đã có file tương thích. Capture Ethernet/IP thông thường không tương thích với model AWID hiện tại.

**Replay:** dùng PCAP/PCAPNG có timestamp; giao diện luôn ghi rõ chế độ REPLAY. CSV hiện chỉ hỗ trợ phân tích Offline.

**Live:** chọn mạng được phép và thiết bị thu, xem chẩn đoán, xác nhận quyền giám sát rồi Start. Card/driver phải có đường thu 802.11 thực tế phù hợp. Ô tần số chỉ đối chiếu dữ liệu thu, không tự đặt hoặc đảo kênh. Xem [hướng dẫn Live Monitoring](docs/LIVE_MONITORING_GUIDE.md).

Có thể phân tích file bằng CLI hiện có:

```powershell
.\scripts\run_analysis.ps1 "D:\du-lieu\file-cua-ban.csv"
```

Thay đường dẫn bằng file của bạn; hỗ trợ cả `.pcap` và `.pcapng`. [Hướng dẫn bộ phân tích file](docs/USER_GUIDE.md) mô tả schema và giới hạn; xem trợ giúp của `scripts/analyze_file.py` để tra tham số CLI.

## Phạm vi AI và kiểm thử

Model hiện phân loại bốn nhóm **Normal, Flooding, Impersonation và Injection** theo 75 đặc trưng AWID 2. Không tự tương thích AWID3, CIC-Bell-DNS, WSN-DS hoặc mọi loại lưu lượng Wi-Fi.

- Chưa có dữ liệu độc lập phù hợp; chưa tìm thấy AWID Test khả dụng trong project để đánh giá lại. Các chỉ số trong `training_meta.json` là kết quả lịch sử của model, không phải độ chính xác trên Wi-Fi của người dùng.
- Mapping đặc trưng đã được kiểm tra ở mức hợp đồng phần mềm; đối chiếu PCAP/AWID thực tế cùng frame vẫn cần dữ liệu tham chiếu.
- Score của classifier chưa được hiệu chỉnh thành xác suất bị tấn công. Cảnh báo là sự kiện cần xem xét, không tự xác nhận mạng an toàn hoặc một cuộc tấn công.
- Fixture/mock dùng để kiểm tra phần mềm; không phải dữ liệu tấn công độc lập hoặc số liệu vận hành thực.

Kết quả kiểm thử được ghi theo từng thời điểm trong [PROGRESS.md](PROGRESS.md); [FINAL_AUDIT.md](FINAL_AUDIT.md) là bản audit ngày 05/12/2026. Không dùng các kết quả đó để suy ra mọi phần cứng hoặc dữ liệu đã được nghiệm thu. Cách bổ sung dữ liệu đánh giá nằm trong [hướng dẫn kiểm thử độc lập](docs/INDEPENDENT_VALIDATION.md).

## Cấu trúc mã nguồn và GitHub

```text
backend/app/       API, inference, capture, database, dịch vụ và giao diện
scripts/           Launcher, phân tích file và công cụ kiểm tra
tests/             Mã kiểm thử và fixture phần mềm
docs/              Hướng dẫn cài đặt, sử dụng và demo
saved_models/      Model, schema đặc trưng, metadata và ảnh kết quả lịch sử
start.bat          Khởi động ứng dụng trên Windows
```

Giữ mã nguồn, schema `backend/app/core/data/awid2_schema.json`, tests, tài liệu, các file requirements và artifact model cần thiết khi chia sẻ project. `.gitignore` loại môi trường Python, file bí mật, dataset local, runtime/database, capture, log, cache, thư mục `work/` và bản project trùng ở bên trong.

`work/evidence.zip`, nếu có trên máy phát triển, là bằng chứng kiểm thử lưu local và không nằm trong bản clone GitHub. Không cần file đó để chạy ứng dụng. `.gitignore` chỉ áp dụng cho file chưa được Git theo dõi; với bản clone đã có lịch sử, kiểm tra các file chuẩn bị commit trước khi push.

## Tài liệu

- [Cài đặt Windows](docs/INSTALL_WINDOWS.md)
- [Cài đặt Linux](docs/INSTALL_LINUX.md)
- [Hướng dẫn sử dụng](docs/USER_GUIDE.md)
- [Mapping đặc trưng AWID](docs/FEATURE_MAPPING.md)
- [Live Monitoring và Replay](docs/LIVE_MONITORING_GUIDE.md)
- [Alerts, History và Reports](docs/USER_GUIDE.md)
- [Kịch bản demo đồ án](docs/DEMO_SCENARIO.md)
- [Kế hoạch phát triển](PROJECT_PLAN.md)

**CLI gốc bên dưới chỉ để tham khảo.** Khi chỉ dùng ứng dụng/model, không chạy `main.py` mặc định vì lệnh đó có thể train tiếp. `--eval-only` cũng có thể ghi lại artifact. Chỉ dùng thao tác inference như `main.py --predict ...` hoặc launcher/phần phân tích file ở trên.

Bản repo đã bỏ tài liệu bàn giao theo từng phase và wrapper `scripts/run_server.ps1` trùng chức năng. Windows dùng `start.bat`; Linux dùng `scripts/serve.py`. Giữ bộ kiểm thử và các probe để có thể kiểm tra lại mã nguồn.
