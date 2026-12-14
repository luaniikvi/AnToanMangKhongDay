# WiFi Sentinel AI

Công cụ hỗ trợ phát hiện tấn công mạng Wi-Fi phục vụ đồ án, sử dụng model **LightGBM đã huấn luyện trên AWID 2 / AWID-CLS-R**. Ứng dụng ưu tiên Windows, xử lý dữ liệu trên máy và cung cấp giao diện SOC Dashboard.

Repository: [luaniikvi/AnToanMangKhongDay](https://github.com/luaniikvi/AnToanMangKhongDay).

## Trạng thái dự án

**Lần đầu dùng** · Chọn **Tổng quan → Thử với file mẫu → Bắt đầu phân tích**. Bấm **Xem dòng bị bỏ sót** rồi nhấp đúp một dòng để đọc giải thích. Nút thử cần file mẫu có sẵn trên máy. Xem [4 bước bằng hình ảnh](docs/HUONG_DAN_NHANH.png) hoặc [hướng dẫn sử dụng](docs/DESKTOP_GUIDE.md).

Trong **Phân tích file**, mở **Sai số AI** với CSV có nhãn hoặc **Xem gói tin và điểm phát Wi-Fi** để xem khung, biểu đồ và các địa chỉ quan sát được. Các phần này có trên desktop Qt. Xem [kịch bản demo](docs/DEMO_SCENARIO.md), [kiểm thử](docs/TEST_REPORT.md), [kiến trúc](docs/PROJECT_ARCHITECTURE.md) và [36 câu phản biện](docs/DEFENSE_GUIDE.md).

**Sẵn sàng demo Offline trên Windows.** Nhấp đúp **WiFi Sentinel AI** trên Desktop, mở **Phân tích file** và chọn CSV AWID 2 hoặc PCAP/PCAPNG Wi-Fi tương thích. Nếu chưa có biểu tượng, xem [cách tạo lối tắt](docs/INSTALL_WINDOWS.md#dùng-bản-hiện-tại) hoặc chạy `start.bat`. Desktop PySide6 có tám màn hình tiếng Việt và hỗ trợ xuất báo cáo CSV tóm tắt. Xem [hướng dẫn desktop](docs/DESKTOP_GUIDE.md) và [kết quả đề tài](docs/KET_QUA_DE_TAI.md).

| Phạm vi | Trạng thái kiểm thử |
|---|---|
| Offline và Replay trên Windows | Đã kiểm tra phân tích file, phát lại, cảnh báo, lịch sử và báo cáo. PCAP/PCAPNG cần TShark và khung 802.11 phù hợp. |
| Live Monitor | Đã kiểm thử luồng phần mềm. Chưa xác nhận thu và giải mã khung 802.11 thật bằng AR9271. |
| Linux | Có [hướng dẫn thiết lập](docs/INSTALL_LINUX.md). Chưa chạy thử trên Linux. Cần nhập BSSID thủ công và kiểm tra kênh cùng trạng thái adapter sau khi dừng. |
| Hiệu quả AI | Đã đánh giá trên bản sao AWID Test. Chưa có dữ liệu mạng độc lập có nhãn để kiểm chứng. |

## Chức năng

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
- **Giao diện mặc định:** desktop PySide6 Essentials/QSS, giao tiếp với dịch vụ local. Bản Tkinter và web HTML/CSS/JavaScript/Chart.js được giữ để tương thích.
- **AI:** LightGBM có sẵn, không cần GPU hoặc API key dịch vụ AI bên ngoài.
- **Capture trên Windows:** TShark, Dumpcap và Npcap.

Không cần bước build frontend, Node.js, React, Docker, VMware hoặc Kali Linux để mở ứng dụng. Linux là phương án tương thích capture bổ sung.

## Khởi động trên Windows

Nếu project đã có môi trường `.venv` và model gốc:

```powershell
.\start.bat
```

Launcher mở cửa sổ **WiFi Sentinel AI**, không mở trình duyệt. Chọn **Phân tích file → Chọn file từ máy → Bắt đầu phân tích**, hoặc kéo thả file. Khi hoàn tất, đọc thẻ kết quả, số mẫu, các lưu ý và bước tiếp theo. **Ctrl+K** tìm trang, **Ctrl+R** làm mới; chỉnh chữ trong **Cài đặt → Giao diện** hoặc Ctrl+±. Nút mặt trời đổi sáng/tối, hộp chọn/lưu file dùng cùng bảng màu. Đóng cửa sổ để dừng dịch vụ; ứng dụng hỏi xác nhận nếu còn tác vụ. Xem [hướng dẫn desktop](docs/DESKTOP_GUIDE.md).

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

Thay đường dẫn bằng file của bạn; hỗ trợ cả `.pcap` và `.pcapng`. [Hướng dẫn bộ phân tích file](docs/PHASE2_ANALYZER.md) mô tả schema, tham số và giới hạn.

## Phạm vi AI và kiểm thử

Model hiện phân loại bốn nhóm **Normal, Flooding, Impersonation và Injection** theo 75 đặc trưng AWID 2. Không tự tương thích AWID3, CIC-Bell-DNS, WSN-DS hoặc mọi loại lưu lượng Wi-Fi.

- Bản sao AWID-CLS-R Test và file demo 1.000 dòng được lưu riêng trên máy thử nghiệm. Kho mã nguồn không kèm các file này. Chưa xác minh bản sao với bản gốc hoặc mức trùng với tập huấn luyện. Xem [nguồn dữ liệu](docs/INDEPENDENT_VALIDATION.md) và [kết quả theo từng lớp](docs/OFFLINE_REVIEW_20261212.md).
- Đã chạy đánh giá lại toàn bộ 575.643 dòng của bản mirror: accuracy **98,3233%**, macro-F1 **90,0812%**, tỷ lệ Normal bị phân loại thành tấn công **0,7947%**, tỷ lệ tấn công bị phân loại thành Normal **12,1138%**. Recall Flooding **66,37%**; cần đọc per-class metrics thay vì chỉ accuracy. Đây là kết quả dataset trên model cố định, không phải kiểm chứng mạng độc lập hoặc metric alert đã tổng hợp. Hash model trước/sau không đổi.
- Mapping đặc trưng đã được kiểm tra ở mức hợp đồng phần mềm; đối chiếu PCAP/AWID thực tế cùng frame vẫn cần dữ liệu tham chiếu.
- Score của classifier chưa được hiệu chỉnh thành xác suất bị tấn công. Cảnh báo là sự kiện cần xem xét, không tự xác nhận mạng an toàn hoặc một cuộc tấn công.
- Fixture/mock dùng để kiểm tra phần mềm; không phải dữ liệu tấn công độc lập hoặc số liệu vận hành thực.

Kết quả kiểm thử được ghi theo từng thời điểm trong [PROGRESS.md](PROGRESS.md); [FINAL_AUDIT.md](FINAL_AUDIT.md) là bản audit ngày 05/12/2026. Không dùng các kết quả đó để suy ra mọi phần cứng hoặc dữ liệu đã được nghiệm thu. Cách bổ sung dữ liệu đánh giá nằm trong [hướng dẫn kiểm thử độc lập](docs/INDEPENDENT_VALIDATION.md).

## Cấu trúc mã nguồn và GitHub

```text
backend/app/       API, inference, capture, database, dịch vụ và giao diện
desktop/           Desktop Qt, design system và client local; bản Tkinter tương thích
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
- [Live Monitoring và Replay](docs/PHASE5_MONITORING.md)
- [Alerts, History và Reports](docs/PHASE6_THREATS.md)
- [Kịch bản demo đồ án](docs/DEMO_SCENARIO.md)
- [Kế hoạch phát triển](PROJECT_PLAN.md)

**CLI gốc bên dưới chỉ để tham khảo.** Khi chỉ dùng ứng dụng/model, không chạy `main.py` mặc định vì lệnh đó có thể train tiếp. `--eval-only` cũng có thể ghi lại artifact. Chỉ dùng thao tác inference như `main.py --predict ...` hoặc launcher/phần phân tích file ở trên.

---

# Hướng dẫn CLI/training gốc (giữ để tham khảo)

Dự án phát hiện tấn công mạng Wi-Fi (AWID 2: `Normal`, `Flooding`, `Impersonation`, `Injection`) sử dụng **LightGBM**, đã được tối ưu cho laptop CPU đa nhân (Ryzen 5 5600H / 16 GB RAM), hỗ trợ **train tiếp từ lần cuối** và **lưu model để dùng lại không cần train lại**.

---

## 1. Lưu ý quan trọng để tránh nhầm lẫn

- **Chạy bình thường (`python main.py`) KHÔNG train lại từ đầu** — mặc định chương trình **tự động kiểm tra và train tiếp** từ model/checkpoint gần nhất (nếu chưa có model nào thì mới train mới).
- **`--rounds N`** chỉ là tham số chỉnh **số vòng muốn train thêm** trong lần chạy đó (mặc định là `250`).
- Muốn **xóa hết tiến trình cũ để train lại từ đầu**, phải thêm cờ **`--reset`**.

---

## 2. Tất cả các lệnh chạy qua `main.py`

| Mục đích | Câu lệnh | Ghi chú |
|---|---|---|
| **Train mới (lần đầu) hoặc train tiếp (các lần sau)** | `python main.py` | Tự động train tiếp thêm `250` vòng từ lần cuối |
| **Train tiếp với số vòng tùy chọn** | `python main.py --rounds 100` | Train tiếp thêm `100` vòng (nếu chưa có model sẽ train mới `100` vòng) |
| **Xóa model cũ, train lại từ đầu** | `python main.py --reset` | Xóa model/checkpoint cũ rồi train mới `250` vòng |
| **Train lại từ đầu với số vòng tùy chọn** | `python main.py --reset --rounds 150` | Xóa cũ và train mới `150` vòng |
| **Đánh giá lại model đã lưu (không train)** | `python main.py --eval-only` | Nạp `saved_models/wifi_ids_lgbm.pkl` đánh giá trên tập Test |
| **Dự đoán file CSV mới (không train)** | `python main.py --predict duong_dan.csv` | Dùng model đã lưu để phân loại gói tin trong file CSV mới |
| **Dự đoán và xuất kết quả ra file CSV** | `python main.py --predict duong_dan.csv --output ket_qua.csv` | Lưu cột `predicted_label` và `confidence` ra file |
| **Xử lý lại CSV gốc, bỏ qua cache** | `python main.py --no-cache` | Có thể kết hợp cùng `--reset` hoặc `--eval-only` |
| **Xem nhanh trợ giúp CLI** | `python main.py --help` | In danh sách toàn bộ tham số |

---

## 3. Cơ chế lưu tiến độ khi bị gián đoạn (`Ctrl + C`)

- Trong lúc đang train, thanh tiến trình sẽ hiển thị `%`, tốc độ, thời gian còn lại, tổng số vòng tích lũy và `loss`.
- Cứ mỗi **25 vòng**, hệ thống tự lưu checkpoint tạm vào `saved_models/checkpoint_latest.txt`.
- Nếu bạn bấm **`Ctrl + C`** để tạm dừng giữa chừng, hệ thống sẽ lưu ngay trạng thái đang train dở. Lần sau bạn chỉ cần chạy lại `python main.py` (hoặc `python main.py --rounds ...`) là sẽ tiếp tục từ đúng điểm đã lưu.

---

## 4. Dùng lại model trong code Python khác (không cần train lại)

Sau khi train xong, model được lưu tại `saved_models/wifi_ids_lgbm.pkl`. Bạn có thể nạp trực tiếp vào script demo/ứng dụng khác như sau:

```python
import pandas as pd
from file_manager import ID_TO_LABEL, load_model_for_inference, preprocess_for_inference

# 1. Nạp model và danh sách đặc trưng đã lưu
model, feature_names, meta = load_model_for_inference()
print("Model rounds:", meta.get("total_iterations"), "| Accuracy:", meta.get("last_accuracy"))

# 2. Đọc dữ liệu thô chuẩn AWID (154 hoặc 155 cột, không header, '?' là giá trị thiếu)
df_raw = pd.read_csv("duong_dan_file_moi.csv", header=None, na_values="?", low_memory=False)
X = preprocess_for_inference(df_raw, feature_names)

# 3. Dự đoán
pred_ids = model.predict(X)
probs = model.predict_proba(X)
labels = [ID_TO_LABEL[i] for i in pred_ids]
```

---

## 5. Giải thích đơn giản các file trong `saved_models/`

- `wifi_ids_lgbm.pkl`: **Bộ não của AI** (file model đã train xong, dùng để dự đoán trực tiếp không cần train lại).
- `model_features.pkl`: **Danh sách 75 cột dữ liệu** mà model cần đọc đúng thứ tự khi dự đoán.
- `training_meta.json`: **Sổ ghi chép** (lưu số vòng đã train, độ chính xác Accuracy/F1 và thời gian cập nhật).
- `checkpoint_latest.txt`: **Bản lưu tạm** khi đang train dở hoặc bấm `Ctrl + C`, giúp lần sau chạy tiếp đúng chỗ cũ (tự xóa khi train xong hoàn chỉnh).
- `confusion_matrix.png`: **Ảnh ma trận nhầm lẫn** (xem model đoán đúng/nhầm bao nhiêu gói tin ở từng loại tấn công).
- `feature_importance.png`: **Ảnh top 15 cột quan trọng nhất** mà model dựa vào để phát hiện tấn công.
- `preprocessed_data.joblib`: **Bộ nhớ đệm dữ liệu** đã làm sạch để lần sau mở lên train nhanh hơn *(file này được `.gitignore` bỏ qua để không làm nặng repo Git)*.
