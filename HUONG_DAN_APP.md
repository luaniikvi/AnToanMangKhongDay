# Chạy WiFi Sentinel AI

Hướng dẫn này viết cho chính máy này: Kali Rolling, Python 3.13.15, `.venv` đã
cài đủ, `tshark` 4.6.10 và `dumpcap` đã có quyền. Ba lệnh dưới là đủ để mở app.

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
.venv/bin/python -B scripts/desktop.py          # app desktop (Qt)
.venv/bin/python -B scripts/serve.py            # bản web, cùng API
```

Đóng cửa sổ desktop là dừng dịch vụ. Không chạy desktop và web cùng lúc trên
cùng một `runtime/`.

---

## 1. Kiểm tra môi trường trước khi chạy

Chạy một lần sau khi pull code mới hoặc đổi máy:

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
.venv/bin/python -m pip check
tshark -v | head -1
dumpcap -D | head -5
```

Kỳ vọng trên máy này:

| Kiểm tra | Kết quả đúng |
|---|---|
| `pip check` | `No broken requirements found.` |
| `tshark -v` | `TShark (Wireshark) 4.6.10.` |
| `dumpcap -D` | liệt kê `wlan0`, `wlan1`, `usb0`, `any`, `lo`, … **không cần sudo** |

`dumpcap` chạy được không cần sudo là điều kiện để Live hoạt động. Máy này đã
đúng: `/usr/bin/dumpcap` có `cap_net_admin,cap_net_raw=eip` và tài khoản
`luaniikvi` nằm trong nhóm `wireshark`.

Nếu `dumpcap -D` báo `permission denied`:

```bash
sudo dpkg-reconfigure wireshark-common     # chọn Yes
sudo usermod -aG wireshark "$USER"
newgrp wireshark                          # hoặc đăng xuất rồi đăng nhập lại
```

Nếu thiếu gói Python:

```bash
.venv/bin/python -m pip install -r requirements.txt
```

---

## 2. Mở app desktop

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
.venv/bin/python -B scripts/desktop.py
```

`-B` chặn ghi `__pycache__`. Không cần `sudo` — mở bằng tài khoản thường.

Tham số:

| Tham số | Dùng khi |
|---|---|
| `--runtime-dir work/demo-runtime` | tách dữ liệu demo khỏi lịch sử thật |
| `--port 8123` | cố định cổng loopback thay vì tự chọn |
| `--tshark /đường/dẫn/tshark` | dùng bản tshark khác |

Lần đầu mở, app nâng cấp SQLite lên phiên bản 5. Muốn giữ bản sao lưu thì
sao lưu thư mục dữ liệu **khi dịch vụ đã dừng**.

Kiểm tra app sống: cửa sổ mở, thanh bên trái có mục **Giám sát mạng**. Lần chạy
thử trên máy này app khởi động sạch, không lỗi ra stderr.

---

## 3. Mở bản web (tuỳ chọn)

Đóng desktop trước, rồi:

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
.venv/bin/python -B scripts/serve.py --open-browser
```

Mở `http://127.0.0.1:8000/`. Cổng bận thì thêm `--port 8001`.

Kiểm tra API:

```bash
curl -s http://127.0.0.1:8000/api/health
curl -s http://127.0.0.1:8000/api/model/info
```

`/api/health` phải trả `"status":"ok"` và `"model_loaded":true`. Đo thật trên
máy này:

```json
{"status":"ok","phase":7,"mode":"offline","model_loaded":true, ...}
```

`"mode":"offline"` là bình thường: chế độ này nói chưa có phiên thu trực tiếp
nào đang chạy, không phải app hỏng.

App chỉ mở dịch vụ trên loopback, không ra mạng ngoài.

---

## 4. Ba cách đưa dữ liệu vào app

### 4.1 Đọc file có sẵn (dễ nhất, không cần quyền gì)

Menu **Phân tích tệp** — chọn `.pcap`, `.pcapng` hoặc `.csv` AWID rồi bấm bắt đầu.
Đường này không đụng card WiFi, không cần monitor mode, không cần root.

Dùng để kiểm tra model trước khi động đến phần cứng:
các file `/tmp/v_flood.pcapng`, `/tmp/v_inj3.pcapng`, `/tmp/v_imp2.pcapng` từ
phiên test trước đều đọc được và cho ra nhãn tương ứng.

### 4.2 Live — thu trực tiếp từ card

Đây là phần cần chuẩn bị card. Vào **Giám sát mạng → Thu trực tiếp (Live)**.

Trình tự trên màn hình:

1. Bấm **Đọc mạng và thiết bị**.
2. Chọn **Thiết bị thu** (ví dụ `wlan1`).
3. Chọn **Mạng Wi-Fi** trong danh sách, hoặc nhập **BSSID** thủ công nếu card
   đã ở Monitor.
4. Bấm **Chuyển sang Monitor** (chỉ hiện trên Linux).
5. Bấm **Bắt đầu giám sát**. Nút **Dừng giám sát** hiện ở thanh trên, nằm ngoài
   vùng cuộn nên luôn bấm được.

Ô **Tần số đối chiếu (MHz)** là tuỳ chọn — điền khi muốn app kiểm tra kênh thu
có khớp kênh của mạng đích.

### 4.3 Replay — phát lại một capture

Tab **Phát lại (Replay)**: bấm **Thêm bản ghi** để nạp file, chọn bản ghi rồi
bấm **Bắt đầu phát lại**. Nó đẩy file qua đúng pipeline của Live, có giới hạn
thời gian, nên thấy được app xử lý y như thu thật mà không cần bắt sóng lại.

---

## 5. Cài helper chuyển Monitor (một lần)

Nút **Chuyển sang Monitor** gọi một helper qua `pkexec`, và helper đó **chưa
được cài trên máy này** (`/usr/local/libexec/wifi-sentinel-mode` không tồn tại).
Không cài thì bấm nút sẽ báo lỗi.

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
sudo install -D -o root -g root -m 0755 \
    desktop/wifi_mode_helper.py /usr/local/libexec/wifi-sentinel-mode
```

Cài lại mỗi khi file `desktop/wifi_mode_helper.py` thay đổi.

Helper chỉ tác động lên đúng USB được chọn, giữ nguyên tên thiết bị, và để
NetworkManager tiếp tục chạy. Polkit hỏi mật khẩu mỗi lần đổi chế độ.

Trước khi chuyển sang Monitor: **dừng Live/Replay** và **ngắt kết nối WiFi của
USB đó**. Không làm vậy thì NetworkManager giành lại card giữa phiên.

---

## 6. Chạy thử không cần nhìn màn hình

Xác nhận app khởi động được mà không mở cửa sổ:

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
QT_QPA_PLATFORM=offscreen timeout 15 .venv/bin/python -B scripts/desktop.py \
    --runtime-dir work/smoke-test
```

Không in gì và thoát bằng `124` (timeout giết) nghĩa là app chạy ổn định, không
crash. Có traceback nghĩa là môi trường hỏng.

Kiểm tra web không cần trình duyệt:

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
.venv/bin/python -B scripts/serve.py --port 8123 --runtime-dir work/smoke-web &
sleep 10
curl -s http://127.0.0.1:8123/api/health
pkill -f "serve.py --port 8123"
```

---

## 7. Đánh giá model, không cần mở app

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
.venv/bin/python -B scripts/evaluate_model.py
```

In accuracy, macro/weighted F1, balanced accuracy, ECE, precision/recall/F1 từng
lớp, đường đánh đổi theo ngưỡng và độ bền khi thiếu đặc trưng. Không train lại,
không bắt traffic.

---

## 8. Sự cố thường gặp

| Hiện tượng | Nguyên nhân | Cách sửa |
|---|---|---|
| `dumpcap: permission denied` | chưa vào nhóm `wireshark` | `sudo usermod -aG wireshark "$USER"` rồi đăng nhập lại |
| Bấm **Chuyển sang Monitor** báo lỗi helper | chưa cài helper | mục 5 |
| Card tự về managed giữa phiên | NetworkManager giành lại | ngắt kết nối WiFi của card đó trước khi chuyển Monitor |
| Đổi kênh không ăn | monitor VIF bám kênh uplink | `nmcli connection down "<tên mạng>"` trước, nhớ bật lại sau |
| Cổng 8000 bận | phiên cũ chưa chết | `--port 8001`, hoặc `pkill -f scripts/serve.py` |
| `"model_loaded":false` | artifact thiếu/hỏng | kiểm tra `saved_models/wifi_ids_lgbm.pkl` và `model_features.pkl` |
| App mở nhưng không có dữ liệu | chưa chọn phiên | vào **Lịch sử dự đoán → Xem theo phiên** |

Không chạy hai `tshark`/`dumpcap` cùng đọc một interface — capture sẽ hỏng.

---

## 9. Bàn phím

| Phím | Tác dụng |
|---|---|
| `Ctrl+R` | làm mới |
| `Ctrl+=` / `Ctrl+-` | đổi cỡ chữ |
| `Tab` / `Shift+Tab` | chuyển tiêu điểm |
| `Enter` trên dòng lịch sử | mở chi tiết |
| `Esc` | đóng hộp thoại |
| `Ctrl+F` | tìm trong trang (Lịch sử dự đoán, Cảnh báo) |
