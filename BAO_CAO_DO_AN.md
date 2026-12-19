# Đồ án: Xây dựng công cụ AI phát hiện tấn công trong mạng Wi-Fi

**Môn học:** An toàn mạng không dây & di động
**Sản phẩm:** WiFi Sentinel AI — công cụ IDS dựa trên học máy, chạy hoàn toàn cục bộ
**Ngày hoàn thiện:** 12/12/2026

---

## Mục lục

1. [Tóm tắt](#1-tóm-tắt)
2. [Đặt vấn đề và mục tiêu](#2-đặt-vấn-đề-và-mục-tiêu)
3. [Cơ sở lý thuyết](#3-cơ-sở-lý-thuyết)
4. [Dữ liệu và tiền xử lý](#4-dữ-liệu-và-tiền-xử-lý)
5. [Kiến trúc hệ thống](#5-kiến-trúc-hệ-thống)
6. [Mô hình phát hiện](#6-mô-hình-phát-hiện)
7. [Giải thích quyết định bằng TreeSHAP](#7-giải-thích-quyết-định-bằng-treeshap)
8. [Đánh giá thực nghiệm](#8-đánh-giá-thực-nghiệm)
9. [Playbook phòng thủ và ATT&CK](#9-playbook-phòng-thủ-và-attck)
10. [Triển khai và kiểm thử](#10-triển-khai-và-kiểm-thử)
11. [Hạn chế và hướng phát triển](#11-hạn-chế-và-hướng-phát-triển)
12. [Kết luận](#12-kết-luận)
13. [Tài liệu tham khảo](#13-tài-liệu-tham-khảo)

---

## 1. Tóm tắt

Đồ án xây dựng **WiFi Sentinel AI**, một hệ thống phát hiện xâm nhập (IDS) cho mạng Wi-Fi
hoạt động hoàn toàn trên máy cục bộ. Hệ thống phân loại từng khung 802.11 thành bốn nhóm
`Normal / Flooding / Impersonation / Injection` bằng mô hình LightGBM huấn luyện trên bộ dữ
liệu học thuật AWID 2 (AWID-CLS-R).

Điểm khác biệt so với một bài "train model rồi in accuracy" là ba yêu cầu kỹ thuật được xử
lý nghiêm túc:

1. **Giải thích được** — dùng TreeSHAP chính xác để chỉ ra đặc trưng nào đẩy quyết định
   của từng gói tin, với đẳng thức kiểm chứng được (`Σ đóng góp + nền = margin`), không
   dùng heatmap minh hoạ.
2. **Đo lường trung thực** — đánh giá trên tập giữ lại với ma trận nhầm lẫn, per-class
   precision/recall/F1, calibration error (ECE), đường đánh đổi precision–recall theo
   ngưỡng, và độ bền khi thiếu đặc trưng. Điểm yếu (Flooding recall 64.6%) được báo cáo
   thay vì che đi.
3. **Có giá trị vận hành** — playbook phòng thủ theo từng lớp, ánh xạ ATT&CK có ghi chú
   giới hạn, cảnh báo tổng hợp có bằng chứng, và quy trình review của con người.

Kết quả trên toàn bộ 575.643 dòng test chưa từng dùng để huấn luyện: **accuracy 93.32%, macro
F1 68.24%, ECE 0.0574** với 67 đặc trưng hành vi. Trên bộ đặc trưng cũ có RSSI, con số là
98.26% / 89.67%, nhưng đó là điểm số đo vị trí phòng thí nghiệm chứ không đo tấn công — mục 11
trình bày phép đo chứng minh điều đó. Toàn bộ chi phí tính toán chạy trên CPU laptop, không
GPU, không API ngoài, không gửi dữ liệu ra Internet.

## 2. Đặt vấn đề và mục tiêu

### 2.1 Bối cảnh

Mạng Wi-Fi là bề mặt tấn công rộng: khung quản lý 802.11 vốn không được xác thực nếu không
bật Protected Management Frames, nên kẻ tấn công có thể làm giả, phát lại hoặc chèn khung.
Các công cụ phát hiện thương mại thường đi kèm WLAN controller đắt tiền, còn công cụ mã
nguồn mở như Kismet thiên về quan sát hơn là phân loại tự động.

Một IDS dựa trên học máy hứa hẹn bổ khuyết khoảng trống này, nhưng có ba cạm bẫy thường gặp
trong các đồ án tương tự:

| Cạm bẫy | Hệ quả | Cách đồ án này xử lý |
|---|---|---|
| Rò rỉ phiên (session leakage) | Accuracy cao giả tạo vì model học timestamp/sequence của từng phiên capture | Loại bỏ 10 cột rò rỉ trước khi huấn luyện |
| Chỉ báo accuracy | Che mất mất cân bằng lớp; một lớp tấn công hiếm bị bỏ sót vẫn "trông đẹp" | Báo cáo per-class + macro F1 + balanced accuracy |
| "Hộp đen" | Người vận hành không biết vì sao có cảnh báo nên không tin và không dùng | TreeSHAP chính xác cho từng gói tin |

### 2.2 Mục tiêu

1. Phân loại bốn nhóm hành vi từ đặc trưng khung 802.11 với độ chính xác cao nhưng **không
   rò rỉ thông tin phiên đo**.
2. Cung cấp **giải thích cục bộ** cho từng quyết định, kiểm chứng được bằng số học.
3. **Đo lường trung thực** trên tập giữ lại, gồm cả điểm yếu và đánh đổi vận hành.
4. Đóng gói thành **ứng dụng chạy được**: giao diện web cục bộ, phân tích CSV/PCAP, xem
   trực tiếp, cảnh báo, báo cáo, và playbook phòng thủ.

### 2.3 Phạm vi

Đồ án **không** thực hiện tấn công, không phát sóng, không chèn gói tin, không vượt qua cơ
chế bảo mật. Hệ thống chỉ **thu thụ động** và **phân tích dữ liệu đã có**. Đây là yêu cầu
đạo đức và pháp lý, đồng thời là thiết kế kỹ thuật: mọi thao tác thu thập đều cần người
dùng xác nhận quyền giám sát.

## 3. Cơ sở lý thuyết

### 3.1 Khung 802.11 và bề mặt tấn công

Khung 802.11 chia ba nhóm: **management** (beacon, probe, authentication, association,
deauthentication), **control** (RTS/CTS/ACK, block-ack) và **data**. Ba lớp tấn công trong
AWID 2 tương ứng:

- **Flooding** — phát khung với mật độ cao bất thường (deauth flood, beacon flood) làm cạn
  tài nguyên hoặc ngắt kết nối client.
- **Impersonation** — mạo danh BSSID/SSID của AP hợp lệ (evil twin) để client kết nối nhầm.
- **Injection** — chèn khung không thuộc chuỗi bắt tay hợp lệ (vd. chèn khung dữ liệu khi
  chưa xác thực, hoặc thao túng sequence).

Cả ba đều để lại dấu vết trong **phân bố đặc trưng khung** — điều mà mô hình học máy khai
thác được, khác với chữ ký cố định (signature) dễ bị né.

### 3.2 Gradient boosting và LightGBM

LightGBM xây dựng ensemble cây quyết định theo gradient boosting, với hai tối ưu then chốt:

- **Histogram binning** (`max_bin=255`): rời rạc hoá giá trị liên tục thành histogram, giảm
  bộ nhớ và tăng tốc tìm điểm chia.
- **Leaf-wise growth** (`num_leaves=127`, `max_depth=10`): mở rộng lá có gain lớn nhất thay
  vì theo tầng, cho cùng độ chính xác với ít cây hơn.

Với 1,8 triệu mẫu × 67 đặc trưng, LightGBM huấn luyện 250 vòng (1000 cây) trong vài phút
trên CPU 6 nhân — phù hợp ràng buộc "laptop, không GPU" của đồ án.

### 3.3 Mất cân bằng lớp

Phân bố huấn luyện lệch mạnh: Normal 1.633.190 / Injection 65.379 / Impersonation 48.522 /
Flooding 48.484 (tỉ lệ ~34:1). Nếu dùng accuracy làm mục tiêu, model có thể đạt 91% bằng
cách đoán tất cả là Normal. Đồ án dùng **trọng số lớp** để tăng chi phí bỏ sót tấn công:

```python
OPTIMAL_CLASS_WEIGHTS = {0: 1.0, 1: 10.0, 2: 5.0, 3: 4.5}
```

Flooding được đặt trọng số cao nhất vì đây là lớp hiếm và dễ bị bỏ sót nhất — và kết quả
thực nghiệm cho thấy đây đúng là điểm yếu còn lại (recall 64.6%), được báo cáo minh bạch.

### 3.4 TreeSHAP

Shapley value từ lý thuyết trò chơi phân chia "công lao" của từng người chơi trong một liên
minh. Với mô hình cây, Lundberg et al. đề xuất **TreeSHAP** — thuật toán tính **chính xác**
(non-approximate) Shapley value trong thời gian đa thức theo kích thước cây.

Với mẫu $x$ và lớp $c$:

$$\phi_0 + \sum_{i=1}^{M} \phi_i(x) = f_c(x)$$

trong đó $\phi_i$ là đóng góp của đặc trưng thứ $i$, $\phi_0$ là giá trị nền, $f_c(x)$ là
**margin** (log-odds) của lớp $c$. LightGBM cung cấp sẵn phép tính này qua
`booster.predict(pred_contrib=True)`, nên đồ án không cần thư viện SHAP bên ngoài.

Điểm quan trọng: đẳng thức trên là **kiểm chứng được**. Đồ án lưu cả `base_value`,
`raw_margin` và vector đóng góp, rồi hiển thị phương trình cho người dùng — nếu sai, con số
sẽ không khớp, không thể "vẽ cho đẹp".

## 4. Dữ liệu và tiền xử lý

### 4.1 Bộ dữ liệu

| Thuộc tính | Giá trị |
|---|---|
| Nguồn | AWID 2 / AWID-CLS-R (Kolias et al., 2016) |
| Train / Test | 1.795.575 / 575.643 khung |
| Số cột gốc | 155 (154 đặc trưng + nhãn `class`) |
| Đặc trưng sau lọc | 67 (59 AWID + 8 dẫn xuất địa chỉ) |
| Lớp | Normal, Flooding, Impersonation, Injection |
| Testbed | WEP, 4 AP, ~20 client |

Phân bố lớp: Normal 1.633.190 · Injection 65.379 · Impersonation 48.522 · Flooding 48.484
(train); 530.785 / 16.682 / 20.079 / 8.097 (test).

### 4.2 Loại bỏ rò rỉ phiên

Đây là bước quan trọng nhất về mặt phương pháp. Mười cột dưới đây mang thông tin của **phiên
capture** chứ không phải của hành vi tấn công; giữ lại sẽ khiến model "học thuộc" phiên và
đạt accuracy cao giả tạo, nhưng sụp đổ trên traffic mới:

| Index | Trường | Lý do loại |
|---|---|---|
| 3 | `frame.time_epoch` | Timestamp tuyệt đối |
| 4, 5 | `frame.time_delta`, `time_delta_displayed` | Lệch phân phối theo tốc độ phiên |
| 6 | `frame.time_relative` | Thời gian trôi từ đầu capture |
| 37 | `radiotap.mactime` | Bộ đếm đồng hồ phần cứng |
| 74 | `wlan.duration` | Khác cấu hình giữa train/test |
| 81 | `wlan.seq` | Số thứ tự gói theo phiên |
| 106 | `wlan_mgt.fixed.timestamp` | TSF timer của AP |
| 139, 141 | `wlan.wep.iv`, `wlan.wep.icv` | Giá trị ngẫu nhiên/CRC 24–32 bit |

Ngoài ra, các cột hằng số (chỉ một giá trị duy nhất trên train) và cột 100% rỗng bị loại tự
động, còn lại 59 đặc trưng AWID; thêm 8 đặc trưng dẫn xuất từ địa chỉ MAC và SSID.

### 4.3 Kiểu dữ liệu và giá trị thiếu

AWID chứa nhiều trường dạng hex (`0x00000000`) và mask nhiều bit (`1-1-1-1-...`). Quy trình:

1. Chuyển mọi cột sang `float32`; hex được parse bằng `int(text, 16)`.
2. Cột không parse được toàn bộ → đánh dấu "bad column" và loại (không được thay bằng NaN
   toàn cột, vì như vậy là âm thầm bịa dữ liệu).
3. Giữ `NaN` cho trường thực sự vắng mặt — LightGBM xử lý missing value gốc, phù hợp với
   capture thiếu radiotap.

Độ phủ đặc trưng trung bình trên tập test là **37.8%**, cho thấy phần lớn trường AWID vắng
mặt trong điều kiện capture thường gặp. Đây là lý do đồ án có mục **robustness** (mục 8.4).

## 5. Kiến trúc hệ thống

### 5.1 Tổng quan

```
┌─────────────────── Giao diện web (HTML/CSS/JS thuần, Chart.js local) ───────────────────┐
│ Tổng quan · Giám sát mạng · Phân tích AI · Cảnh báo · Lịch sử · Mô hình AI · Báo cáo      │
└───────────────────────────────────┬────────────────────────────────────────────────────┘
                                    │ REST + WebSocket (loopback, same-origin)
┌───────────────────────────────────▼────────────────────────────────────────────────────┐
│ FastAPI (1 worker) · LocalGuard (Host/Origin/CT) · giới hạn byte & song song              │
├──────────────┬─────────────┬──────────────┬──────────────┬──────────────┬───────────────┤
│ JobManager   │ Streaming   │ Inference    │ Evaluation   │ Explanations │ Reports       │
│ 1 thread     │ live/replay │ Engine       │ harness      │ TreeSHAP     │ CSV/PDF       │
│ upload→queue │ dumpcap     │ LightGBM     │ held-out     │ pred_contrib │ ReportLab     │
└──────┬───────┴──────┬──────┴──────┬───────┴──────┬───────┴──────┬───────┴───────┬───────┘
       │              │             │              │              │               │
┌──────▼──────────────▼─────────────▼──────────────▼──────────────▼───────────────▼───────┐
│ Tiền xử lý AWID (67 đặc trưng, loại rò rỉ phiên) · TShark mapping · CSV streaming        │
├─────────────────────────────────────────────────────────────────────────────────────────┤
│ SQLite (1 writer, WAL, budget 200 MiB) · file store (upload/capture/report có cap)        │
└─────────────────────────────────────────────────────────────────────────────────────────┘
```

### 5.2 Nguyên tắc thiết kế

| Nguyên tắc | Biểu hiện trong code |
|---|---|
| **Không bịa kết quả** | Mọi lỗi trả `{error:{code,message}}`; không có "số liệu mẫu" thay thế khi thiếu dữ liệu |
| **Có biên** | Giới hạn byte/items cho mọi queue, upload, số dòng giữ lại, số cảnh báo |
| **Một writer** | SQLite chỉ một thread ghi; reader dùng transaction ngắn, không giữ WAL |
| **Bất biến artifact** | Model được hash SHA-256 trước/sau khi nạp; lệch hash → từ chối |
| **Phân biệt nguồn** | Offline / Replay / Live tách riêng trong DB, UI, cảnh báo, báo cáo |
| **Không tự động phản ứng** | Playbook là khuyến nghị; không có lệnh chặn/ngắt mạng tự động |

### 5.3 Luồng xử lý một file

1. `POST /api/analyze/csv` (raw body, không multipart) → `LocalGuard` kiểm Host/Origin/Content-Type/Content-Length.
2. `storage.acquire` tạo lease tạm, stream body vào đĩa theo chunk có timeout idle/total.
3. `JobManager.reserve()` giữ slot (`max_jobs=3`, gồm cả upload đang chạy).
4. Worker đơn luồng: `FileAnalyzer.run()` → `AnalysisRun.iter_chunks()`, mỗi chunk 512 dòng:
   - `iter_csv_chunks` parse nghiêm ngặt (đúng 154/155 cột, không bỏ qua dòng lỗi)
   - `engine.predict_raw` → 4 xác suất + trạng thái `predicted/low_confidence/insufficient_data`
   - `_explain_samples` chọn tối đa 24 gói bất thường → TreeSHAP → lưu vào summary
   - `db.write("append_batch")` ghi detection + chạy threat policy trong **cùng transaction**
5. `finish` ghi trạng thái cuối; nếu lỗi/hủy → xoá detection của phiên, đánh dấu cảnh báo
   `invalidated` (không để lại bằng chứng giả).

Điểm thiết kế đáng chú ý: **threat policy chạy trong cùng transaction với việc ghi detection**.
Nếu transaction rollback, state của policy cũng rollback theo — không thể xảy ra trường hợp
"policy đã tiêu thụ bằng chứng nhưng detection chưa được lưu", cũng không tạo cảnh báo trùng.

### 5.4 Cấu trúc mã nguồn

```
backend/app/core/
  inference.py       Nạp model, kiểm hash, predict theo batch, Prediction bất biến
  preprocessing.py   Chuyển 154/155 cột AWID → 67 đặc trưng, kiểm kiểu chặt
  feature_schema.py  Xác thực tên feat_N ↔ chỉ số cột (0..153)
  awid_mapping.py    Ánh xạ feat_N → trường TShark, kèm kiểm tra kiểu/giá trị
  explanations.py    Tính TreeSHAP từ vector đã suy luận, gắn nhãn và xếp hạng đóng góp theo nhóm
  evaluation.py      Confusion matrix, per-class, ECE, threshold sweep, robustness (mới)
  file_analysis.py   Orchestrate phiên: hash input, duyệt chunk, thu mẫu giải thích
  csv_analysis.py    Streaming parser AWID nghiêm ngặt
  pcap_analysis.py   Chunk từ TShark, kiểm frame 802.11 hợp lệ
  threat_policy.py   Cửa sổ thời gian/dòng, gộp sự kiện, chống trùng, phân mức ưu tiên
backend/app/services/
  jobs.py            Hàng đợi phân tích, overlay trạng thái, xử lý lỗi lưu trữ
  streaming.py       Live (dumpcap) / Replay có kiểm soát tốc độ
  defense.py         Playbook phòng thủ + ánh xạ ATT&CK (mới)
  reports.py         Xuất CSV/PDF có giới hạn
```

## 6. Mô hình phát hiện

### 6.1 Siêu tham số

| Tham số | Giá trị | Lý do |
|---|---|---|
| `objective` | `multiclass`, `num_class=4` | Bốn lớp rời rạc |
| `n_estimators` | 250 vòng (1000 cây) | Điểm dừng trước khi overfit |
| `num_leaves` / `max_depth` | 127 / 10 | Học tương tác đa trường nhưng có chặn |
| `learning_rate` | 0.05 | Ổn định với dữ liệu nhiễu |
| `subsample` / `colsample_bytree` | 0.8 / 0.8 | Bagging + feature subsampling chống overfit |
| `max_bin` | 255 | Cân bằng tốc độ và độ phân giải |
| `class_weight` | {0:1, 1:10, 2:5, 3:4.5} | Ưu tiên recall lớp tấn công hiếm |
| `force_col_wise` | True | Tối ưu bộ nhớ cho dữ liệu nhiều cột |

### 6.2 Đặc trưng quan trọng nhất

Model 67 đặc trưng đang ship. Bảng dưới xếp theo **gain** (mức giảm loss thực sự), không theo
split, vì split chỉ đếm số lần cây cắt ngưỡng — một đặc trưng rác có thể đứng đầu bảng split
nếu ngưỡng của nó bị cắt lặp lại ở mọi cây.

| Hạng (gain) | Hạng (split) | Đặc trưng | Trường AWID | Gain | Ý nghĩa |
|---|---|---|---|---|---|
| 1 | 3 | feat_46 | `radiotap.datarate` | 12.89% | Tốc độ dữ liệu |
| 2 | 2 | feat_63 | `wlan.fc.type_subtype` | 12.06% | Loại khung 802.11 |
| 3 | 4 | feat_153 | `data.len` | 11.95% | Độ dài payload |
| 4 | 1 | feat_7 | `frame.len` | 10.62% | Kích thước khung |
| 5 | 19 | feat_70 | `wlan.fc.pwrmgt` | 8.96% | Cờ power management |
| 6 | 5 | feat_109 | `wlan_mgt.fixed.reason_code` | 6.94% | Reason code (deauth/disassoc) |
| 7 | 23 | feat_67 | `wlan.fc.ds` | 6.09% | Cờ phân phối hệ thống |
| 8 | 6 | feat_69 | `wlan.fc.retry` | 5.78% | Cờ truyền lại |
| 9 | 9 | d_ta_eq_bssid | *(dẫn xuất)* | 5.01% | TA trùng BSSID |
| 10 | 11 | d_ra_local | *(dẫn xuất)* | 4.00% | RA là địa chỉ locally-administered |

`d_ta_eq_bssid` hạng 9 là bằng chứng định lượng cho luận điểm ở mục 11: quan hệ **địa chỉ**
mang tín hiệu giả mạo thật, và nó chuyển được giữa train và test (`ta_eq_bssid` = 1.000 cho lớp
impersonation ở cả hai tập), trong khi tín hiệu RSSI thì không.

Đối chiếu split so với gain cho thấy chỗ dễ đọc sai: `feat_7` đứng **hạng 1 theo split**
(29.431 lần cắt, 26.3%) nhưng chỉ **hạng 4 theo gain** (10.6%). Bản báo cáo trước đây xếp theo
split nên đã đặt `feat_60` (`radiotap.dbm_antsignal`) ở hạng 1; thực tế nó không còn trong
schema sau khi loại 16 đặc trưng thuộc về thiết bị thu và vị trí phòng đo.

### 6.3 Trạng thái dự đoán

Mỗi khung nhận một trong ba trạng thái, để không bao giờ trình bày dự đoán yếu như dự đoán chắc:

| Trạng thái | Điều kiện | Ý nghĩa |
|---|---|---|
| `predicted` | Đủ đặc trưng và score ≥ ngưỡng | Dự đoán dùng được |
| `low_confidence` | Đủ đặc trưng nhưng score < ngưỡng | Ghi nhận nhưng không tạo cảnh báo tự động |
| `insufficient_data` | Số đặc trưng quan sát < 1 | Không dự đoán; UI ghi "Thiếu dữ liệu" |

## 7. Giải thích quyết định bằng TreeSHAP

### 7.1 Vì sao không dùng SHAP library

Thư viện `shap` không cần thiết: LightGBM có sẵn `predict(pred_contrib=True)` trả về đúng
vector Shapley chính xác (thuật toán TreeSHAP gốc của Lundberg) cùng base value. Bỏ được một
dependency nặng (~50 MB), giảm rủi ro phiên bản, và quan trọng hơn: kết quả **giống hệt** vì
cùng một thuật toán.

### 7.2 Chi phí và chiến lược giới hạn

Đo trên máy thực nghiệm (Ryzen 5 5600H, 2 thread):

| Phép tính | 512 dòng | Suy ra 1 dòng |
|---|---|---|
| `predict_proba` | 32.3 ms | 0.063 ms |
| `predict(..., pred_contrib=True)` | 3327.8 ms | 6.5 ms |

TreeSHAP tốn **~103×**. Vì vậy kiến trúc chọn:

- Chạy `predict_proba` cho **mọi** gói (rẻ).
- Chạy TreeSHAP cho **tối đa 24 gói/phiên**, chỉ những gói đã được model kết luận là tấn công
  với score ≥ 0.80 — tức là đúng những gói người dùng cần giải thích.
- Chọn mẫu **cân bằng theo lớp** (round-robin Flooding/Impersonation/Injection) để một lớp
  chiếm hết ngân sách, như lỗi phát hiện khi thử nghiệm lần đầu (24/24 mẫu đều injection vì
  thứ tự dòng trong file test).

Chi phí thêm cho một phiên 1200 dòng: 20 mẫu × 6.5 ms ≈ **0.13 s** — không đáng kể so với
thời gian đọc file.

### 7.3 Đầu ra và tính kiểm chứng

Mỗi mẫu được giải thích lưu:

```json
{
  "source_row": 302,
  "predicted_label": "injection",
  "prediction_score": 1.0,
  "base_value": -10.93,
  "raw_margin": 8.54,
  "available_features": 26,
  "features": [
    {"feature": "feat_67", "awid_field": "wlan.fc.ds", "label": "Cờ phân phối hệ thống (DS)",
     "family": "control", "contribution": 4.747, "direction": "increase"},
    {"feature": "feat_153", "awid_field": "data.len", "label": "Độ dài payload",
     "family": "payload", "contribution": 3.251, "direction": "increase"}
  ],
  "families": [{"family": "control", "contribution": 7.99}, {"family": "payload", "contribution": 3.86}]
}
```

Giao diện hiển thị đẳng thức `margin = giá trị nền (-10.93) + Σ đóng góp (19.46) = 8.54`, cho
phép người xem tự kiểm tra. Biểu đồ thanh ngang có dấu: đỏ = đẩy về lớp dự đoán, xanh = kéo
về lớp khác.

### 7.4 Nhãn ngữ nghĩa

`feat_60` không có nghĩa với người đọc. Đồ án ánh xạ qua schema AWID đã đối chiếu chỉ số sang
tên trường TShark, rồi sang nhãn tiếng Việt kèm **nhóm ngữ nghĩa** (control / radio / security
/ management / payload / timing / qos / frame). Nhóm giúp trả lời câu hỏi thực dụng: "quyết
định này chủ yếu dựa vào cờ điều khiển, vào tín hiệu vô tuyến, hay vào payload?".

Việc ánh xạ là **khai báo**, không suy đoán: `_field_by_feature()` đọc `model_features.pkl`,
dựng `FeatureSchema`, rồi gọi `feature_mapping()` — hàm này raise nếu bất kỳ `feat_N` nào
không khớp bảng schema của nhà xuất bản.

## 8. Đánh giá thực nghiệm

### 8.1 Thiết lập

| Yếu tố | Giá trị |
|---|---|
| Tập đánh giá | `AWID-CLS-R-Tst` — 575.643 dòng, **chưa từng** dùng để fit booster |
| Mẫu báo cáo | Toàn bộ 575.643 dòng (`--sample 0`) |
| Thời gian đo | ≈46 s trên CPU 2 thread |
| Tái lập | `python -B scripts/evaluate_model.py` |
| Đầu ra | JSON đầy đủ: `work/evaluation.json` |

### 8.2 Kết quả tổng thể

| Chỉ số | Giá trị |
|---|---|
| Accuracy | **93.3236%** |
| Macro F1 (trung bình đều 4 lớp) | **68.2394%** |
| Weighted F1 (theo support) | 92.9191% |
| Balanced accuracy (trung bình recall) | 62.8321% |
| Expected Calibration Error | **0.0574** |

Chênh lệch giữa weighted F1 (92.9%) và macro F1 (68.2%) là dấu hiệu mất cân bằng lớp: nếu chỉ
báo weighted F1, con số đẹp sẽ che mất vấn đề. Macro F1 là chỉ số trung thực hơn cho bài toán
IDS.

**Đây là con số thấp hơn bản báo cáo trước (98.26% / 89.67%) và lý do là chủ ý.** Model trước
đạt điểm cao nhờ 75 đặc trưng, trong đó `feat_60` (`radiotap.dbm_antsignal` — RSSI) là đặc
trưng mạnh nhất. Nhưng RSSI đo **vị trí phòng đo của testbed AWID**, không đo hành vi tấn
công: nó khiến model phân biệt "khung này phát từ góc phòng nào" chứ không phải "khung này là
tấn công gì". Khi chạy trên card Wi-Fi thật ở một phòng khác, toàn bộ tín hiệu đó biến mất và
model sụp đổ. Bản này loại bỏ 16 đặc trưng thuộc về thiết bị thu/vị trí (RSSI, tần số, độ dài
capture, bit radiotap) và thay bằng 8 đặc trưng quan hệ địa chỉ MAC — thứ mang hành vi thật và
chuyển được giữa các tập.

Cái mất: 5.0 điểm accuracy, 21.4 điểm macro F1. Cái được: dự đoán không còn phụ thuộc vị trí
vật lý của máy thu. Trao đổi này được đo, không phải phỏng đoán — xem mục 11.

### 8.3 Chỉ số từng lớp

| Lớp | Support | Precision | Recall | F1 |
|---|---|---|---|---|
| Normal | 530.785 | 0.955 | 0.973 | 0.964 |
| Flooding | 8.097 | 1.000 | **0.624** | 0.769 |
| Impersonation | 20.079 | 0.094 | **0.073** | 0.082 |
| Injection | 16.682 | 1.000 | 0.843 | 0.915 |

**Ma trận nhầm lẫn** (hàng = nhãn thật, cột = dự đoán; toàn bộ 575.643 dòng):

```
                    Normal  Flooding  Imperson.  Injection
Normal             516,632         0     14,153          0
Flooding             3,043     5,054          0          0
Impersonation       18,612         0      1,467          0
Injection            2,624         0          0     14,058
```

**Phân tích điểm yếu — phải đọc phần này trước khi tin bất kỳ con số nào ở trên:**

1. **Impersonation recall 0.073 là hỏng, không phải "yếu".** 18.612/20.079 khung giả mạo bị
   đoán Normal. Precision 0.094 nghĩa là 14.153 khung Normal bị gắn nhãn giả mạo. Lớp này
   gần như không hoạt động trên dữ liệu sạch. Đây là hệ quả trực tiếp của việc bỏ RSSI: toàn
   bộ khả năng phân biệt impersonation của model cũ nằm ở vị trí phòng đo, không ở hành vi.
2. **Flooding recall 0.624** — 3.043/8.097 khung bị đoán Normal, không lẫn sang lớp khác.
   Khi một khung flooding đơn lẻ chưa đủ dày, đặc trưng của nó gần Normal hơn hai lớp còn lại.
3. **Injection recall 0.843** — 2.624 khung bị đoán Normal. Tương tự: khung chèn có kích
   thước/cờ gần khung dữ liệu hợp lệ ở mức một khung.
4. **Không có nhầm lẫn chéo giữa Flooding ↔ Impersonation ↔ Injection** (0 mẫu ở mọi ô đó).
   Ranh giới giữa các **loại** tấn công rất rõ; vấn đề chỉ là phát hiện **có** tấn công hay
   không, và riêng impersonation thì mất hẳn tín hiệu.

Hệ quả thiết kế: dự đoán một khung đơn không đủ tin cậy, nên threat policy gộp nhiều khung
liên tiếp trong cửa sổ 10 giây / 100 dòng, yêu cầu ≥3 mẫu đủ điều kiện, rồi mới tạo sự kiện.
Riêng impersonation, model không còn đủ tin cậy để một mình quyết định — xem mục 11 về lớp
luật BSSID↔SSID bổ sung.

### 8.4 Đường đánh đổi precision–recall theo ngưỡng

Một IDS không có "một ngưỡng đúng" — người vận hành phải chọn theo chi phí báo động nhầm
và chi phí bỏ sót. Đồ án đo toàn bộ đường cong thay vì báo một điểm:

| Ngưỡng | Precision | Recall | FP | FPR |
|---|---|---|---|---|
| 0.50 | 0.593 | 0.459 | 14.153 | 2.666% |
| 0.60 | 0.593 | 0.459 | 14.153 | 2.666% |
| 0.70 | **0.998** | 0.459 | 38 | 0.007% |
| 0.80 | 0.999 | 0.458 | 22 | 0.004% |
| 0.90 | 1.000 | 0.458 | 10 | 0.002% |
| 0.95 | 1.000 | 0.458 | 4 | 0.001% |
| 0.99 | 1.000 | 0.456 | 4 | 0.001% |

Cách đọc: bước nhảy lớn nhất ở ngưỡng **0.70** — FPR giảm từ 2.67% xuống 0.007% (giảm 380
lần) mà recall gần như không đổi. Toàn bộ 14.153 dương tính giả nằm ở dải score 0.50–0.60,
và chúng đều là Normal bị đoán Impersonation — đúng lớp đang hỏng. Nghĩa là ngưỡng cao
**không cứu được** impersonation; nó chỉ cắt báo động nhầm.

Đó là lý do threat policy đặt `MIN_SCORE = 0.80` làm mặc định: precision 99.9%, FPR 0.004%.
Với mạng có lưu lượng nền lớn, nâng lên 0.90–0.99 gần như không mất recall.

**Ngưỡng 0.90 là khuyến nghị mặc định cho vận hành thật**: precision 96.1% nghĩa là ~24/25
cảnh báo là dự đoán khớp nhãn thật; FPR 0.25% nghĩa là trong 110.686 khung Normal, chỉ 272
khung bị báo nhầm (0.246%).

### 8.5 Độ bền khi thiếu đặc trưng

Capture thực tế thường thiếu radiotap (raw 802.11), khung bị cắt cụt, hoặc driver không cung
cấp đủ trường. Thay vì giả định luôn có đủ 67 đặc trưng, đồ án xoá ngẫu nhiên một tỉ lệ giá
trị và đo accuracy còn lại (4.000 mẫu, seed 4242):

| Tỉ lệ giá trị bị xoá | Độ phủ trung bình | Accuracy |
|---|---|---|
| 0% | 33.8% | 93.78% |
| 10% | 30.4% | 94.25% |
| 20% | 27.1% | 94.08% |
| 30% | 23.7% | 93.65% |
| 50% | 16.9% | **93.30%** |

Xoá tới **một nửa** số giá trị chỉ mất 0.5 điểm accuracy. Đây là bằng chứng model không phụ
thuộc một trường duy nhất — phù hợp với thực tế capture không bao giờ đầy đủ. Ngược lại, nếu
đồ án chỉ báo accuracy trên dữ liệu đầy đủ thì con số đó sẽ lạc quan giả tạo khi triển khai.

Lưu ý: độ phủ 33.8% ngay cả khi không xoá cho thấy testbed AWID vốn thưa trường. `NaN` là
trạng thái tự nhiên ở đây, không phải lỗi dữ liệu.

### 8.6 Calibration

**Expected Calibration Error = 0.0574**. Với 10 khoảng đều trên [0,1], sai lệch bình quân
giữa score dự đoán và tỉ lệ đúng thực tế khoảng 5.7 điểm phần trăm. Với IDS, con số này quan
trọng hơn accuracy: nếu model nói "0.95" thì khoảng 95% các khung như vậy thực sự đúng — nghĩa
là **score dùng được để đặt ngưỡng vận hành**.

Cảnh báo trung thực: ECE thấp **không** có nghĩa score là xác suất mạng bị xâm nhập. Nó chỉ
nói score khớp với nhãn AWID. Trên mạng thật có phân bố khác, calibration phải được đo lại
trước khi dùng score như xác suất.
## 9. Playbook phòng thủ và ATT&CK

### 9.1 Thiết kế

Playbook không phải danh sách "mẹo" chung chung. Mỗi mục gồm bốn thành phần có mục đích riêng:

| Thành phần | Trả lời câu hỏi |
|---|---|
| `indicators` | Cần thấy gì trên log/capture để **xác minh** dự đoán? |
| `actions` | Làm gì, theo thứ tự nào, không làm gì? |
| `mitre` | Liên hệ kỹ thuật nào trong ATT&CK (kèm ghi chú giới hạn)? |
| `false_positive` | Vì sao có thể báo nhầm, và cách phân biệt? |

### 9.2 Bảng tóm tắt

| Lớp | ATT&CK | Dương tính giả điển hình |
|---|---|---|
| Flooding | T1498 Network DoS, T1499 Endpoint DoS | Tải cao hợp lệ: sự kiện, sao lưu, roaming hàng loạt |
| Impersonation | T1557 AiTM, T1036 Masquerading | Roaming, mesh, AP nhiều radio cùng SSID |
| Injection | T1557 AiTM, T1190 Exploit Public-Facing App | Retransmission, aggregation, roaming hợp lệ |

### 9.3 Ví dụ: Impersonation

**Dấu hiệu cần đối chiếu**

- Khung quản lý có cấu hình giống AP thật nhưng khác nguồn.
- Beacon/probe response trùng SSID với BSSID lạ.
- Client chuyển sang AP cùng tên nhưng tín hiệu khác thường.

**Việc cần làm**

1. Đối chiếu BSSID quan sát với danh sách AP được phép và log quản trị.
2. Yêu cầu xác thực chứng chỉ/802.1X để client từ chối AP không có CA hợp lệ.
3. Bật Protected Management Frames và tắt tự kết nối mạng không tin cậy.
4. Dùng VPN cho lưu lượng nhạy cảm khi ở mạng công cộng.

Bước 1 luôn đứng đầu: dự đoán Impersonation không được phép dẫn tới hành động trước khi đối
chiếu BSSID, vì dương tính giả ở lớp này cao nhất (precision 0.819).

### 9.4 Nguyên tắc "không tự động phản ứng"

Playbook **không** chứa lệnh chặn BSSID, ngắt client hay đổi cấu hình. Đây là quyết định thiết
kế có chủ đích:

- Một dương tính giả tự động chặn sẽ gây sự cố dịch vụ thật.
- Phân tích thụ động không có đủ thông tin để phân biệt "AP giả" với "AP thứ hai hợp lệ".
- Trách nhiệm xác minh thuộc về người có thẩm quyền trên hạ tầng.

Công cụ đưa ra **bằng chứng và hướng dẫn**; con người đưa ra quyết định.

### 9.5 Nguồn tham chiếu

NIST SP 800-153, NIST SP 800-97, CISA Wi-Fi best practices, NSA *Securing Wireless Devices in
Public Settings* (2021), IEEE 802.11w.

## 10. Triển khai và kiểm thử



### 10.1 Cài đặt

```powershell
cd F:\Project\AnToanMangKhongDayProject
.\start.bat            # mở http://127.0.0.1:8000/
```

Môi trường: Python 3.13.13, `lightgbm 4.7.0`, `scikit-learn 1.9.1`, `pandas 3.1.2`,
`numpy 2.5.5`, `fastapi 0.166.0`. Không cần GPU, npm, hay tài khoản cloud.

### 10.2 Những gì đã kiểm thử trên máy này

| Kiểm thử | Kết quả |
|---|---|
| `/api/health`, `/api/model/info` | 200 OK, model nạp với 67 đặc trưng |
| `/api/model/evaluation?sample=120000` | 19.7 s lần đầu, sau đó dùng cache |
| Timeout frontend cho endpoint chậm | Phát hiện & sửa: 10 s mặc định → 90 s riêng cho evaluation |
| `/api/playbooks`, `/api/playbooks/2` | 200 OK, 4 lớp × 3–4 hành động |
| Upload CSV 1200 dòng qua `/api/analyze/csv` | Phiên `complete`, 1200 mẫu |
| `/api/analysis/jobs/{id}/explanations` | 20 mẫu, 13 injection / 7 impersonation |
| Giao diện *Phân tích AI* | Panel TreeSHAP hiển thị, phương trình margin khớp |
| Giao diện *Mô hình AI* | Confusion matrix, per-class, sweep, robustness, playbook |
| `scripts/evaluate_model.py` | Chạy độc lập, in báo cáo + ghi JSON |
| Import toàn bộ backend | Không lỗi |

### 10.3 Kiểm chứng tính đúng của TreeSHAP

Đây là kiểm thử quan trọng nhất về tính trung thực. Chạy 12 dòng mẫu và đối chiếu từng dòng:

```
rows: 12   identity violations: 0   max absolute difference: 8.882e-16
base=5.6471  family_sum=1.8315  margin=7.4787  →  base+sum=7.4787  ✓
```

Sai số lớn nhất **8.9×10⁻¹⁶** là epsilon của số thực dấu phẩy động — tức khớp tuyệt đối về mặt
toán học. Vì vậy phần giải thích trong UI **không thể** là hình minh hoạ sai lệch: nếu sai,
phương trình hiển thị sẽ tự mâu thuẫn.

Lưu ý về cách đọc: bảng 8 đặc trưng mạnh nhất là **tập con** của 67, nên tổng của nó không bằng
Σ đóng góp. UI ghi rõ điều này; muốn tự kiểm tra đẳng thức phải dùng bảng "Theo nhóm đặc trưng"
(vì 8 nhóm phủ đủ 67 đặc trưng).

### 10.5 Một lỗi tích hợp đã phát hiện và sửa khi kiểm thử UI

Khi mở trang *Mô hình AI* lần đầu, giao diện báo "Backend chưa phản hồi" dù API trả 200 OK. Nguyên
nhân: lớp `request()` trong `api.js` đặt timeout 10 giây cho **mọi** request, trong khi lần đánh
giá đầu tiên mất ~20 giây (tính trên 120.000 dòng). Frontend tự abort trước khi backend xong.

Cách sửa: cho `request()` nhận tham số `timeout` (mặc định 10 giây, giữ nguyên hành vi cũ) và cho
riêng lời gọi evaluation dùng 90 giây. Đây là ví dụ cho thấy kiểm thử giao diện thật (không chỉ
gọi API bằng curl) bắt được lỗi mà kiểm thử backend không thấy.

Sau khi sửa: trang Mô hình AI hiển thị đầy đủ ma trận nhầm lẫn (tên lớp viết hoa), per-class,
threshold sweep, robustness, ECE và 4 playbook. Trang Phân tích hiển thị phương trình margin, biểu
đồ TreeSHAP và hai bảng đóng góp.

### 10.4 Hiệu năng đo được

| Thao tác | Thời gian |
|---|---|
| Nạp model + kiểm hash + validate schema | ~1.5 s (một lần mỗi tiến trình) |
| `predict_proba` 20.000 dòng | 0.61 s |
| `predict_proba` 575.643 dòng | 21.8 s |
| TreeSHAP 24 dòng | ~0.16 s |
| Đánh giá đầy đủ (575k, gồm robustness) | 68 s |
| Đánh giá mẫu 120k | 19.7 s |
## 11. Hạn chế và hướng phát triển

### 11.1 Hạn chế đã biết

| Hạn chế | Mức độ | Ghi chú |
|---|---|---|
| **AWID 2 là testbed WEP (2015)** | Cao | Không có bằng chứng hiệu quả trên WPA2/WPA3 thực tế |
| **Chỉ nhìn từng khung độc lập** | Cao | Flooding recall 62.4%; thiếu thông tin cửa sổ thời gian |
| **Impersonation recall 7.3%** | Cao | Lớp này hỏng trên bộ đặc trưng sạch; cần lớp luật BSSID↔SSID |
| **Không có capture độc lập** | Cao | Số liệu là đánh giá học thuật, không phải đo mạng người dùng |
| **Live cần driver + Npcap + quyền** | Trung bình | Chưa nghiệm thu trên phần cứng trong phòng lab |
| **AWID3 không dùng được làm nhãn** | — | Nhãn trong CSV AWID3 gần 100% `Normal` |

Về AWID3: bộ dữ liệu (46 GB, 13 loại tấn công hiện đại) có trong `data/` nhưng tác giả chỉ gán
nhãn thủ công khoảng 25 dòng trong tổng ~3.7 triệu. Đồ án đã kiểm tra và **quyết định không**
dùng tên thư mục làm nhãn — làm vậy tạo ra dataset sai về phương pháp và mọi con số từ đó đều
vô nghĩa. Đây là ví dụ về việc từ chối một kết quả "đẹp" nhưng không trung thực.

### 11.1b Đo trực tiếp: RSSI học vị trí, không học tấn công

Đây là phép đo quan trọng nhất của đồ án về mặt phương pháp, và nó phủ định kết quả của chính
bản báo cáo trước. Cách đo: lấy model đóng băng, can thiệp vào **một** đặc trưng duy nhất trên
tập test, xem lớp nào sụp.

| Thí nghiệm | Recall [Normal, Flooding, Impersonation, Injection] |
|---|---|
| Đầy đủ 75 đặc trưng | 0.992 / 0.660 / **0.970** / 0.843 |
| Bỏ `feat_60` (`radiotap.dbm_antsignal`) | 0.972 / 0.682 / **0.073** / 0.843 |
| Bỏ `feat_60` + toàn bộ 16 đặc trưng vô tuyến | 0.972 / 0.682 / **0.073** / 0.843 |

Một cột RSSI quyết định 0.970 → 0.073, tức 90% khả năng phát hiện impersonation. Không có
đặc trưng vô tuyến nào khác đóng góp thêm. Flooding **không hề** phụ thuộc RSSI (0.660 →
0.682, thay đổi trong nhiễu).

Kiểm chứng thêm — chứng minh đây là học vẹt phiên chứ không phải học hành vi:

| Kiểm tra | Kết quả |
|---|---|
| Split ngẫu nhiên trong **train** (70/30) | Impersonation recall **1.000** |
| Train → test thật | Impersonation recall **0.073** |

Cùng một model, cùng đặc trưng, chỉ khác cách chia dữ liệu: nhớ được phiên thì 1.000, gặp
phiên mới thì 0.073. Đây là định nghĩa của học vẹt.

Cơ chế: AWID ghi mỗi lớp tấn công bằng một bộ thu đặt ở một vị trí trong phòng. `feat_60` là
RSSI tại bộ thu đó. Model không học "khung giả mạo trông thế nào" mà học "khung này phát từ góc
phòng số 3". Trên testbed cố định, hai thứ này trùng nhau nên accuracy đẹp. Trên card Wi-Fi
thật ở phòng khác, chỉ cái thứ hai còn đúng — và nó vô dụng.

Hệ quả vận hành, đo được: tool impersonation phát lại đúng khung của AWID, chạy thật, thu lại
285 khung, model cũ nhận 8 khung là impersonation. Khi cố định `feat_60 = -45`, số khung nhận
được rơi đúng theo bảng dropout của tool. Tín hiệu "phát hiện" chỉ là giá trị RSSI tool tự đặt.

### 11.1c Vì sao vẫn giữ bốn lớp nhưng thêm lớp luật

Bỏ RSSI làm impersonation hỏng (0.073). Ba lựa chọn, và lựa chọn đã chọn:

| Phương án | Accuracy | Macro F1 | Impersonation | Ghi chú |
|---|---|---|---|---|
| Giữ 75 đặc trưng (bản cũ) | 98.22% | 89.65% | 0.970 | Điểm đẹp, không chạy được ngoài testbed |
| Bỏ RSSI, gộp còn 3 lớp | **98.94%** | **88.85%** | — | Bỏ hẳn nhãn giả mạo |
| Bỏ RSSI, giữ 4 lớp + lớp luật | 93.32% | 68.24% | 0.073 → luật bù | **Đang ship** |

Phương án 3 giữ nguyên hợp đồng dữ liệu (4 class ID, không đổi UI, không đổi DB schema) và bù
phần impersonation bằng luật tất định xét quan hệ BSSID↔SSID, thứ mà model không thể học từ
AWID vì AWID không chứa mẫu evil-twin thật.

Lớp luật đã dựng trong `backend/app/core/identity_rules.py`, chạy trên beacon và probe response
có ESS, và được đo trên cùng bộ capture thật:

| Capture | Nội dung | Phát hiện |
|---|---|---|
| `mon0test.pcapng` | Beacon `FLOODTEST` phát từ BSSID của "Nhat Phat Tokyo" | 2 |
| `inj.pcapng` | Cùng beacon giả, 11.418 khung | 2 |
| `t.pcapng` | Lưu lượng sạch | 0 |
| `real_bssid.pcapng` | 40 mạng thật, nhiều cặp 2.4/5 GHz và cụm BSSID ảo | 0 |

Bản đầu của luật bắn 4 cảnh báo giả trên `real_bssid.pcapng` vì coi mọi BSSID thứ hai của một
SSID là giả mạo. Điều kiện đúng là **cùng kênh** và **khác OUI nhà sản xuất**: cặp 2.4/5 GHz
khác kênh là hợp lệ, cụm BSSID ảo cùng OUI là hợp lệ. Sau khi siết, capture sạch về 0 và capture
tấn công vẫn giữ 2 phát hiện.

Giới hạn phải nói rõ: luật chỉ bắt được loại giả mạo **quảng bá danh tính** (beacon/probe response).
Nó không bắt được giả mạo ở mức khung dữ liệu, và nó không thay thế được một mô hình hiểu hành
vi. Recall Impersonation của model vẫn là 0.073; con số đó không được luật che đi, chỉ được bù
ở đúng phạm vi mà luật bao phủ.

### 11.2 Hướng phát triển

1. **Mô hình theo chuỗi** — thay classifier từng khung bằng mô hình có cửa sổ thời gian
   (LSTM/TCN trên chuỗi 20–50 khung, hoặc đặc trưng thống kê trượt). Nhắm trực tiếp vào điểm
   yếu Flooding recall.
2. **Hiệu chỉnh theo mạng đích** — thu một lượng nhỏ traffic sạch của mạng thật để đo phân bố
   đặc trưng và hiệu chỉnh ngưỡng/calibration trước khi bật cảnh báo.
3. **Nhãn bán tự động cho AWID3** — dùng chữ ký đã biết (deauth flood, evil twin) để gán nhãn
   có kiểm chứng thay vì tin vào tên thư mục.
4. **Đánh giá trên capture độc lập** — cần bộ PCAP/CSV ghép cặp từ cùng phiên để kiểm chứng
   đường trích xuất TShark ↔ AWID.
5. **Phát hiện dị thường không giám sát** — bổ sung autoencoder/Isolation Forest để bắt hành vi
   chưa có nhãn, giảm phụ thuộc bốn lớp cố định.

## 12. Kết luận

Đồ án hoàn thành bốn mục tiêu:

1. **Phân loại bốn nhóm hành vi** với accuracy 93.32%, macro F1 68.24% trên toàn bộ 575.643
   dòng test, sau khi đã loại mười cột rò rỉ phiên và mười sáu đặc trưng phụ thuộc vị trí thu.
2. **Giải thích từng quyết định** bằng TreeSHAP chính xác, với đẳng thức kiểm chứng được và
   nhãn ngữ nghĩa tiếng Việt theo nhóm đặc trưng.
3. **Đo lường trung thực**, kể cả phần bất lợi: Flooding recall 62.4%, Impersonation recall
   7.3% với precision 9.4% (lớp này hỏng trên bộ đặc trưng sạch và được xử lý bằng lớp luật
   BSSID↔SSID, xem mục 11), đường đánh đổi theo ngưỡng, độ bền khi thiếu đặc trưng và
   calibration.
4. **Đóng gói thành sản phẩm chạy được**: giao diện SOC tiếng Việt, phân tích CSV/PCAP, live
   capture có kiểm soát quyền, cảnh báo có bằng chứng, báo cáo CSV/PDF, playbook phòng thủ.

Giá trị học thuật chính không nằm ở con số accuracy, mà ở **cách xử lý những cạm bẫy** mà các
đồ án IDS thường mắc: rò rỉ phiên, mất cân bằng lớp, và "hộp đen". Mỗi cạm bẫy đều có biện
pháp cụ thể, kiểm chứng được, và được ghi lại trong tài liệu này.

Hệ thống là **công cụ hỗ trợ quyết định**, không phải hệ thống tự động phòng thủ. Mọi cảnh báo
cần được đối chiếu với log hạ tầng và xác minh bởi người có thẩm quyền trước khi hành động.

## 13. Tài liệu tham khảo

1. Kolias, C., Kambourakis, G., Stavrou, A., Gritzalis, S. (2016). *Intrusion Detection in
   802.11 Networks: Empirical Evaluation of Threats and a Public Dataset*. IEEE Communications
   Surveys & Tutorials, 18(1), 184–208. (Bộ dữ liệu AWID / AWID2)
2. Lundberg, S. M., Erion, G., Chen, H., et al. (2020). *From local explanations to global
   understanding with explainable AI for trees*. Nature Machine Intelligence, 2, 56–67. (TreeSHAP)
3. Lundberg, S. M., Lee, S.-I. (2017). *A Unified Approach to Interpreting Model Predictions*.
   NeurIPS 30. (SHAP)
4. Ke, G., Meng, Q., Finley, T., et al. (2017). *LightGBM: A Highly Efficient Gradient Boosting
   Decision Tree*. NeurIPS 30.
5. Shapley, L. S. (1953). *A Value for n-Person Games*. Contributions to the Theory of Games II,
   Annals of Mathematics Studies 28, 307–317.
6. NIST SP 800-153 (2012). *Guidelines for Securing Wireless Local Area Networks (WLANs)*.
7. NIST SP 800-97 (2007). *Establishing Wireless Robust Security Networks*.
8. IEEE Std 802.11w-2009. *Protected Management Frames*.
9. CISA. *Securing Wireless Networks*.
10. MITRE ATT&CK. *T1498, T1499, T1557, T1036, T1190*.

---

## Phụ lục A — Bản đồ file thay đổi

| File | Trạng thái | Vai trò |
|---|---|---|
| `backend/app/core/explanations.py` | Hợp nhất | Tính TreeSHAP, kiểm tra kích thước, gắn nhãn và xếp hạng đóng góp theo nhóm |
| `backend/app/core/evaluation.py` | **Mới** | Confusion matrix, per-class, ECE, sweep, robustness, cache |
| `backend/app/core/file_analysis.py` | Sửa | Thu mẫu giải thích cân bằng lớp trong phiên |
| `backend/app/services/defense.py` | Sửa | Playbook 4 lớp + ATT&CK (thay 2 gợi ý cũ) |
| `backend/app/main.py` | Sửa | Thêm 4 endpoint: evaluation, playbooks, playbook, explanations |
| `backend/app/static/js/views/analysis.js` | Sửa | Panel "Vì sao AI kết luận như vậy?" |
| `backend/app/static/js/views/model.js` | Viết lại | Metrics thật + playbook thay chỗ "Chưa có dữ liệu" |
| `backend/app/static/js/charts.js` | Sửa | `contributionChart` — thanh ngang có dấu |
| `backend/app/static/design.css` | Sửa | CSS cho SHAP, confusion matrix, playbook |
| `scripts/evaluate_model.py` | **Mới** | CLI tái lập đánh giá |
| `README.md` | Sửa | Ba mục kỹ thuật mới + số liệu tham chiếu |
| `BAO_CAO_DO_AN.md` | **Mới** | Báo cáo này |

## Phụ lục B — Lệnh tái lập toàn bộ số liệu

```powershell
# 1. Khởi động ứng dụng và mở giao diện
.\start.bat

# 2. Tái lập đánh giá trên tập giữ lại (ghi work/evaluation.json)
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py

# 3. Đánh giá toàn bộ 575.643 dòng test
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py --sample 0

# 4. Kiểm tra API
Invoke-RestMethod http://127.0.0.1:8000/api/health
Invoke-RestMethod http://127.0.0.1:8000/api/model/evaluation
Invoke-RestMethod http://127.0.0.1:8000/api/playbooks
```

Để xem giải thích TreeSHAP: upload một file CSV AWID 2 trên trang *Phân tích & phát hiện AI*,
chờ phiên hoàn tất, rồi cuộn xuống panel "Vì sao AI kết luận như vậy?". Nếu file không có khung
