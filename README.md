# Wi-Fi IDS (LightGBM) — Hướng Dẫn Sử Dụng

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
