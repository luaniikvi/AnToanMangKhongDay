# Hướng dẫn chạy WiFi Sentinel AI

Hướng dẫn này dùng cho Windows với Python 3.13 và thư viện trong `requirements.txt`.
Đã chạy thử và kiểm chứng trên Windows 10 với Python 3.13.13, LightGBM 4.7.0,
scikit-learn 1.9.1, pandas 3.1.2, numpy 2.5.5.

Kết quả kiểm chứng gần nhất: `/api/health` trả `status: ok`, `model_loaded: true`,
model nạp 75 đặc trưng; đánh giá trên tập giữ lại cho accuracy 98.26% và macro F1 89.67%;
giải thích TreeSHAP khớp đẳng thức `giá trị nền + Σ đóng góp = margin` với sai số 8.9×10⁻¹⁶.

## 1. Chạy hằng ngày

Mở PowerShell, `cd` vào thư mục project (thư mục chứa `start.bat`), rồi chạy:

```powershell
.\start.bat
```

Lệnh trên mở cửa sổ desktop Qt và tự chọn cổng nội bộ. Đóng cửa sổ để dừng dịch vụ. Nếu đã cài bản web trước đây, cập nhật thư viện bằng `.\.venv\Scripts\python.exe -m pip install -r requirements.txt` để bổ sung PySide6.

Để dùng giao diện web và kiểm tra API theo các mục dưới đây, đóng desktop rồi chạy lệnh sau.

```powershell
.\.venv\Scripts\python.exe -B scripts\serve.py --open-browser
```

Trình duyệt mở http://127.0.0.1:8000/ khi backend sẵn sàng. Giữ cửa sổ PowerShell trong lúc sử dụng. Nếu cổng 8000 đang bận, thêm `--port 8001` vào cuối lệnh. Không chạy hai phiên dùng chung thư mục `runtime/`.

## 2. Kiểm tra server

Trong cửa sổ PowerShell thứ hai (đổi cổng nếu cần):

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/health
Invoke-RestMethod http://127.0.0.1:8000/api/model/info
Invoke-RestMethod http://127.0.0.1:8000/api/playbooks
```

Kết quả health cần có `status: ok` và `model_loaded: true`.

## 3. Đánh giá model trên tập giữ lại

Chạy độc lập, không cần mở web. Lệnh này không train lại, không tải dữ liệu, không bắt traffic:

```powershell
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py
```

In ra accuracy, macro/weighted F1, balanced accuracy, ECE, precision/recall/F1 từng lớp,
đường đánh đổi theo ngưỡng và độ bền khi thiếu đặc trưng. Kết quả JSON đầy đủ ghi vào
`work/evaluation.json`.

Tùy chọn:

```powershell
# Đánh giá toàn bộ 575.643 dòng test (khoảng 70 giây trên CPU 2 luồng)
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py --sample 0

# Mẫu nhỏ để thử nhanh
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py --sample 20000
```

Cùng báo cáo này cũng xem được trên giao diện tại trang **Mô hình AI** (có cache, nên lần
mở thứ hai tức thì).

## 4. Xem giải thích TreeSHAP

1. Mở **Phân tích & phát hiện AI**, tải một file CSV AWID 2 (154/155 cột) hoặc PCAP 802.11.
2. Chờ phiên chuyển sang **Hoàn tất**.
3. Cuộn xuống panel **"Vì sao AI kết luận như vậy?"**.

Panel hiển thị tối đa 24 gói tin bất thường thật của phiên (score ≥ 0.80), mỗi gói có:
phương trình `margin = giá trị nền + Σ đóng góp = margin`, biểu đồ thanh có dấu, bảng 8 đặc
trưng đóng góp mạnh nhất và bảng tổng theo nhóm đặc trưng.

Lưu ý khi đọc:
- Đơn vị là **log-odds margin**, không phải xác suất.
- Bảng 8 đặc trưng là tập con của 75, nên tổng của nó nhỏ hơn Σ đóng góp. Muốn tự kiểm tra
  đẳng thức, dùng bảng "Theo nhóm đặc trưng" vì 8 nhóm phủ đủ 75 đặc trưng.
- Nếu file không có gói nào đạt ngưỡng, panel ghi rõ "Chưa có giải thích" thay vì tạo mẫu giả.

Có thể lấy cùng dữ liệu qua API:

```powershell
$id = (Invoke-RestMethod "http://127.0.0.1:8000/api/analysis/jobs?limit=1").items[0].id
Invoke-RestMethod "http://127.0.0.1:8000/api/analysis/jobs/$id/explanations"
```

## 5. Dừng

Nếu đang chạy Live/Replay, nhấn **Stop** trên web và chờ trạng thái inactive. Sau đó nhấn
`Ctrl+C` trong cửa sổ server và chờ shutdown hoàn tất trước khi chạy lại.

## 6. Cài môi trường khi chưa có `.venv`

Chỉ làm bước này khi chưa có thư mục `.venv`. Không sao chép `.venv` từ máy khác.

Cách 1 — dùng `uv` (nếu đã cài):

```powershell
uv venv --python 3.13 .venv
uv pip install --python .venv/Scripts/python.exe -r requirements.txt
uv pip check --python .venv/Scripts/python.exe
.\start.bat
```

Cách 2 — dùng Python chuẩn:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\start.bat
```

Các lệnh cài cần Internet. `requirements.txt` dùng khoảng phiên bản nên lần cài sau có thể nhận
phiên bản thư viện khác. Nếu thiếu model, khôi phục 2 file trong `saved_models/`; không train
lại để thay thế.

## 7. Dữ liệu dùng để đánh giá

`scripts/evaluate_model.py` và trang **Mô hình AI** đọc tập test đã tiền xử lý trong
`saved_models/preprocessed_data.joblib` (sinh ra từ `data/AWID-CLS-R-Tst.csv`). Nếu thiếu cache
này, script báo lỗi rõ ràng thay vì thay bằng dữ liệu tổng hợp.

Muốn tạo lại cache từ CSV (chỉ ghi cache, **không** đụng tới model):

```powershell
.\.venv\Scripts\python.exe -B -c "import sys; sys.path.insert(0,'.'); from file_manager import prepare_awid_dataset, load_and_preprocess_data; assert prepare_awid_dataset(download=False); load_and_preprocess_data(use_cache=True); print('cache ready')"
```

Lệnh này cần `data/AWID-CLS-R-Trn.csv` và `data/AWID-CLS-R-Tst.csv` và mất vài phút.

> **Không dùng `main.py` hoặc `main.py --eval-only`.** Luồng đó gọi `evaluate_and_save()`, tức là
> ghi đè `wifi_ids_lgbm.pkl` và `model_features.pkl`, đồng thời cần `matplotlib`/`seaborn` không
> có trong `requirements.txt`. Model trong `saved_models/` là artifact tin cậy và phải giữ nguyên.


## Phạm vi đã kiểm tra

Đã xác nhận trên máy Windows:
- Backend, giao diện web, SQLite, nạp model và API thông tin model.
- Upload CSV AWID 2 qua `/api/analyze/csv` và phiên phân tích hoàn tất.
- Endpoint giải thích TreeSHAP trả về mẫu thật; đẳng thức Shapley khớp tuyệt đối.
- Endpoint đánh giá trả đủ confusion matrix, per-class, ECE, threshold sweep, robustness.
- Playbook 4 lớp trả về đúng qua `/api/playbooks` và `/api/playbooks/{id}`.
- Giao diện trang **Mô hình AI** và panel giải thích trong **Phân tích & phát hiện AI** hiển thị
  đúng dữ liệu thật (đã kiểm tra bằng trình duyệt, không chỉ bằng API).

Chưa kiểm tra:
- PCAP/Replay: cần TShark 4.4.x, 4.6.x hoặc 5.0.x với đủ trường đúng kiểu dữ liệu AWID.
- Live: cần Npcap, driver/adapter hỗ trợ thu raw 802.11 và quyền capture. Chưa cài driver,
  chưa bắt traffic thật.
- Xuất báo cáo PDF (cần ReportLab và font Unicode phù hợp).
- Độ chính xác trên mạng WPA2/WPA3 thực tế: model huấn luyện trên AWID 2 (testbed WEP), nên
  chưa có bằng chứng hiệu quả ngoài bộ dữ liệu đó.

Không chạy `python main.py` (kể cả `--eval-only`) để mở web hoặc đánh giá: luồng đó ghi đè
artifact model và cần `matplotlib`/`seaborn`. Dùng `start.bat` để giữ nguyên model có sẵn, và
`scripts/evaluate_model.py` để đánh giá chỉ đọc.
