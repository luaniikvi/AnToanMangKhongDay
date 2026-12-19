# WiFi Sentinel AI

Công cụ giám sát và phân tích an toàn mạng không dây, chạy hoàn toàn cục bộ. Một
FastAPI backend, SQLite, một bộ phân tích dùng chung cho giao diện PySide6 và bản
web. Hai nhánh phát hiện chạy song song:

- **Wi-Fi (AWID 2)** — đọc khung IEEE 802.11 + Radiotap bằng TShark. LightGBM dùng
  **67 đặc trưng**: 59 đặc trưng số của AWID 2 cộng 8 đặc trưng dẫn xuất từ địa chỉ
  khung (`d_*`). Bốn lớp: `normal`, `flooding`, `impersonation`, `injection`.
- **Mạng (TCP/IP)** — Ethernet, IPv4/IPv6, TCP/UDP/ICMP, ARP, DNS, luồng hai chiều,
  thiết bị và liên kết quan sát được. **13 quy tắc** thụ động vẫn chạy khi mô hình
  mạng ở trạng thái `untrained`.
- **Quy tắc định danh** (`identity-rules-v1`) — kiểm tra chồng lấn BSSID/SSID trên
  khung beacon và probe response. Nhánh này bắt được impersonation bằng quan hệ địa
  chỉ, phần mà classifier không học được từ đặc trưng AWID.

Chỉ dùng với dữ liệu, mạng và thiết bị mà bạn có quyền giám sát.

---

## 1. Vì sao là 67 đặc trưng

AWID 2 có 154 cột, nhưng phần lớn cột địa chỉ (`wlan.sa`, `wlan.da`, `wlan.ta`,
`wlan.ra`, `wlan.bssid`) là **chuỗi**, nên bộ chuyển cột số bỏ qua và mô hình
không bao giờ thấy ai đang nói chuyện. Tám đặc trưng `d_*` phát biểu lại đúng những
sự kiện đó dưới dạng số:

| Đặc trưng | Nghĩa |
|---|---|
| `d_ta_mcast` | Địa chỉ phát là multicast |
| `d_ta_local` | Địa chỉ phát được gán cục bộ (MAC ảo/giả) |
| `d_ra_mcast` | Địa chỉ nhận là multicast |
| `d_ra_local` | Địa chỉ nhận được gán cục bộ |
| `d_da_mcast` | Địa chỉ đích là multicast |
| `d_sa_local` | Địa chỉ nguồn được gán cục bộ |
| `d_ta_eq_bssid` | Khung phát từ chính AP |
| `d_sa_eq_ta` | Nguồn trùng địa chỉ phát |

Trường thiếu cho ra `NaN`, không phải `0` — "không quan sát được" phải khác "bit
tắt". Giá trị `?` của AWID không bao giờ so sánh bằng một `?` khác. Nhờ vậy một
CSV phát lại và một phiên thu trực tiếp cho ra cùng vector.

Hệ quả thực tế: CSV phải có **67 đầu vào** đúng thứ tự trong
`saved_models/model_features.pkl`, không phải 75 như bản trước.

---

## 2. Yêu cầu

### Phần cứng

| Hạng mục | Mức tối thiểu | Ghi chú |
|---|---|---|
| CPU | 4 lõi, x86-64 | LightGBM dùng `libgomp`, cần AVX |
| RAM | 4 GB | 8 GB nếu phân tích CSV AWID ~1 GB |
| Đĩa | 3 GB trống | `data/AWID-CLS-R-*.csv` chiếm ~1.1 GB và không bắt buộc để chạy app |
| Card Wi-Fi | hỗ trợ monitor mode | Chỉ cần cho Live raw 802.11. Xem mục 7 |

Không có card monitor mode vẫn dùng được **Phân tích tệp**, **Phát lại** và
**Live chế độ mạng**.

### Hệ điều hành

Ubuntu 24.04+, Debian 13+, hoặc Kali Rolling. Cần kernel có `mac80211` và driver
card (ví dụ `ath9k_htc` cho AR9271, `mt7921e` cho MT7921).

### Phiên bản đã kiểm chứng

Đo trên máy dùng để viết tài liệu này:

| Thành phần | Phiên bản |
|---|---|
| Kali Linux | 2026.4, kernel 7.2.15+kali-amd64 |
| Python | 3.13.15 |
| TShark / Dumpcap | 4.6.10 |
| LightGBM | 4.7.0 |
| scikit-learn | 1.9.1 (ghim cứng — model pickle phụ thuộc phiên bản này) |
| pandas | 3.1.2 |
| numpy | 2.5.5 |
| PySide6-Essentials | 6.12.1 |
| FastAPI / Uvicorn | 0.168.3 / 0.58.0 |

---

## 3. Cài gói hệ thống

```bash
sudo apt update
sudo apt install -y \
    python3.13 python3.13-venv python3.13-dev \
    build-essential pkg-config \
    tshark wireshark-common \
    iw iproute2 network-manager \
    pkexec mate-polkit \
    libgomp1 libgl1 libegl1 libxkbcommon-x11-0 libxcb-cursor0 \
    libdbus-1-3 libfontconfig1
```

| Gói | Vì sao cần |
|---|---|
| `python3.13`, `python3.13-venv` | Runtime và venv |
| `build-essential`, `pkg-config` | Biên dịch wheel khi PyPI không có bản dựng sẵn |
| `tshark`, `wireshark-common` | Giải mã gói và `dumpcap` để thu |
| `iw`, `iproute2` | Đọc và đổi chế độ card Wi-Fi |
| `network-manager` | `nmcli` — danh sách mạng và nhả card khỏi NM |
| `pkexec`, `mate-polkit` | Hộp xác thực cho nút chuyển Monitor. GNOME dùng `policykit-1-gnome`, KDE dùng `polkit-kde-agent` |
| `libgomp1` | LightGBM (OpenMP runtime) |
| `libgl1`, `libegl1`, `libxkbcommon-x11-0`, `libxcb-cursor0` | Qt 6. Thiếu `libxcb-cursor0` thì Qt thoát với `could not load the Qt platform plugin "xcb"` |
| `libdbus-1-3`, `libfontconfig1` | Qt và font |

Trong lúc cài `wireshark-common`, màn hình hỏi *"Should non-superusers be able to
capture packets?"* — **chọn Yes**. Chọn No thì `dumpcap` không có
`cap_net_admin,cap_net_raw` và Live hỏng.

Kiểm tra quyền thu, **không dùng sudo**:

```bash
getcap /usr/bin/dumpcap
```

Kỳ vọng:

```
/usr/bin/dumpcap cap_net_admin,cap_net_raw=eip
```

Nếu trống:

```bash
sudo dpkg-reconfigure wireshark-common   # chọn Yes
sudo usermod -aG wireshark "$USER"
newgrp wireshark
```

`newgrp` chỉ áp dụng cho shell hiện tại. Đăng xuất rồi đăng nhập lại để áp dụng
cho toàn phiên.

---

## 4. Tạo môi trường Python

Chạy từ thư mục gốc dự án. Không sao chép `.venv` từ máy khác — wheel phụ thuộc
kiến trúc và phiên bản glibc.

```bash
cd /đường/dẫn/AnToanMangKhongDay

mkdir -p work/server-temp work/pip-cache
export TMPDIR="$PWD/work/server-temp"
export PIP_CACHE_DIR="$PWD/work/pip-cache"
export PYTHONDONTWRITEBYTECODE=1

python3.13 -m venv .venv
.venv/bin/python -m pip install --upgrade pip wheel setuptools
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
```

Kỳ vọng dòng cuối: `No broken requirements found.`

`requirements.txt` ghim `scikit-learn==1.9.1` vì model pickle được tạo bằng đúng
phiên bản đó — nâng lên có thể làm `joblib.load` lỗi hoặc cho prediction khác.
`matplotlib` và `seaborn` chỉ cần khi train lại (sinh confusion matrix và feature
importance); app không import chúng lúc chạy.

`TMPDIR` trỏ vào `work/` để `pip` không đổ đầy `/tmp` khi build wheel.

---

## 5. Kiểm tra môi trường trước khi chạy

```bash
cd /đường/dẫn/AnToanMangKhongDay
.venv/bin/python -m pip check
tshark -v | head -1
dumpcap -D | head -5
.venv/bin/python -B -c "import sklearn; print(sklearn.__version__)"
.venv/bin/python -B -c "import pickle; print(len(pickle.load(open('saved_models/model_features.pkl','rb'))))"
```

| Lệnh | Kết quả đúng |
|---|---|
| `pip check` | `No broken requirements found.` |
| `tshark -v` | `TShark (Wireshark) 4.6.10.` hoặc mới hơn |
| `dumpcap -D` | liệt kê interface thật, **không cần sudo** |
| import sklearn | `1.9.1` |
| đếm đặc trưng | **`67`** — nếu ra `75` thì đang dùng artifact cũ |

`dumpcap -D` chạy được bằng tài khoản thường là điều kiện bắt buộc để Live hoạt động.

Kiểm tra artifact:

```bash
ls -l saved_models/wifi_ids_lgbm.pkl saved_models/model_features.pkl
cat saved_models/training_meta.json
```

Kỳ vọng `~13 MB` và `747 bytes`; `training_meta.json` phải ghi `"num_features": 67`.
**Không train lại để thay thế** khi gặp lỗi môi trường — khôi phục bản gốc từ Git.
`saved_models_backup/` giữ bộ artifact 75 đặc trưng trước đó, chỉ dùng để đối chiếu,
không nạp vào app.

---

## 6. Chạy app

Hai giao diện dùng chung một backend. **Chỉ chạy một trong hai cho mỗi thư mục dữ
liệu** — chúng cùng mở một SQLite và tranh cổng.

### 6.1 App desktop (Qt) — mặc định

```bash
cd /đường/dẫn/AnToanMangKhongDay
.venv/bin/python -B scripts/desktop.py
```

`-B` chặn ghi `__pycache__`. Không dùng `sudo` — app gọi `pkexec` khi cần quyền đổi
chế độ card, chạy cả app bằng root sẽ làm hỏng hộp xác thực Polkit.

| Tham số | Dùng khi |
|---|---|
| `--runtime-dir work/demo-runtime` | tách dữ liệu demo khỏi lịch sử thật |
| `--port 8123` | cố định cổng loopback thay vì tự chọn cổng trống |
| `--tshark /đường/dẫn/tshark` | dùng bản TShark khác |

`--runtime-dir` phải nằm trong `runtime/` hoặc `work/` của dự án; đường dẫn ngoài
bị từ chối với `Runtime must be inside this project's runtime/ or work/ directory`.

Đóng cửa sổ là dừng dịch vụ. Log xoay vòng ở `<TMPDIR>/desktop.log`.

Kiểm tra app sống: cửa sổ mở, thanh bên trái có **Tổng quan**, **Giám sát mạng**,
**Phân tích tệp**, **Lưu lượng mạng**, **Lịch sử dự đoán**, **Cảnh báo**,
**Báo cáo**, **Mô hình AI**, **Cài đặt**.

### 6.2 Bản web

```bash
cd /đường/dẫn/AnToanMangKhongDay
.venv/bin/python -B scripts/serve.py --open-browser
```

Mở `http://127.0.0.1:8000/`. Cổng bận thì thêm `--port 8001`.

```bash
curl -s http://127.0.0.1:8000/api/health
```

Kỳ vọng `"status":"ok"` và `"model_loaded":true`:

```json
{"status":"ok","phase":7,"mode":"offline","model_loaded":true,...}
```

`"mode":"offline"` là bình thường — chưa có phiên thu trực tiếp nào đang chạy.

Cả hai giao diện chỉ mở dịch vụ trên `127.0.0.1`.

### 6.3 Kiểm tra không cần màn hình

```bash
cd /đường/dẫn/AnToanMangKhongDay
QT_QPA_PLATFORM=offscreen timeout 20 .venv/bin/python -B scripts/desktop.py \
    --runtime-dir work/smoke-test
echo "exit=$?"
```

Exit `124` nghĩa là app chạy ổn định đến khi `timeout` giết nó. Có traceback nghĩa
là môi trường hỏng. Xóa `work/smoke-test` sau khi xong.

---

## 7. Ba đường đưa dữ liệu vào app

### 7.1 Phân tích tệp có sẵn

**Phân tích tệp** → chọn `.pcap`, `.pcapng` hoặc CSV AWID → **Kiểm tra tương
thích** → **Bắt đầu phân tích**. Không đụng card Wi-Fi, không cần monitor mode,
không cần quyền đặc biệt.

Định dạng nhận được:

- **PCAP/PCAPNG** — TShark đối chiếu danh sách trường trước khi đọc. Link type phải
  là 802.11, Radiotap hoặc Ethernet. Với capture 802.11, nhánh quy tắc định danh
  chạy thêm trên beacon/probe response.
- **CSV AWID 2** — 154 hoặc 155 cột, hoặc **67 đặc trưng** có tiêu đề đúng thứ tự.
  Cột `class` chỉ dùng để đối chiếu nhãn, không đưa vào model.
- **Bảng tóm tắt Wireshark** (Export → CSV) bị từ chối — thiếu trường kỹ thuật.

Giới hạn mặc định 384 MiB mỗi CSV. Đổi bằng biến môi trường trước khi mở app:

```bash
export WIFI_SENTINEL_CSV_MIB=400   # hợp lệ 1..512
```

### 7.2 Phát lại bản ghi

**Phát lại (Replay)** → **Thêm bản ghi** → chọn tốc độ → **Bắt đầu phát lại**.
Đọc theo timestamp nguồn, không cần phần cứng.

### 7.3 Thu trực tiếp (Live)

Hai chế độ, khác nhau ở chỗ có cần monitor mode hay không:

| Chế độ | Card | Cần monitor mode | Bắt được gì |
|---|---|---|---|
| **Mạng** (`analysis_mode=network`) | managed hoặc Ethernet | Không | TCP/IP, DNS, ARP — app phân tích phần IP bên trong khung Wi-Fi |
| **Wi-Fi** (`analysis_mode=wireless`) | monitor mode | Có | Toàn bộ khung 802.11 + Radiotap → nhánh AWID và quy tắc định danh |

**Chế độ mạng** là đường nhanh nhất và không phụ thuộc phần cứng đặc thù: card
đang kết nối Wi-Fi bình thường là đủ, `dumpcap` bắt ở link type `EN10MB`.

**Chế độ Wi-Fi** cần card hỗ trợ monitor mode và driver bắt khung thật — xem mục 8.

Quy trình Live trên desktop:

1. **Đọc mạng và thiết bị** — app liệt kê interface qua `dumpcap -D` và danh sách
   AP qua `nmcli`. Trên Linux app chỉ hiện card **USB**, nên phải cắm card ngoài.
2. Bấm vào một dòng Wi-Fi để chọn đích. Mỗi BSSID là một dòng riêng, kể cả khi
   trùng tên.
3. Tick hai ô **Tùy chọn ghi**. Hai ô này gắn với **mạng đích**, không gắn với
   card: đổi USB hoặc đổi chế độ không làm mất tick, chỉ mất khi bạn đổi BSSID.
4. Bấm **Bắt đầu giám sát**. Nếu card còn ở managed, app mở luôn hộp **Xác nhận
   đổi chế độ**; đồng ý thì chuyển card sang monitor và bắt đầu thu ngay.

Phiên Live chạy đến khi bấm **Dừng giám sát**. Bật lưu PCAP thì ghi tối đa 64 MiB
đầu tiên; tệp đầy thì app báo và vẫn tiếp tục phân tích các gói sau.

API trực tiếp:

```bash
# Lấy id của interface
curl -s "http://127.0.0.1:8000/api/interfaces?refresh=true"

# Thu chế độ mạng 30 giây trên wlan0
curl -s -X POST http://127.0.0.1:8000/api/capture/start \
  -H 'Content-Type: application/json' \
  -d '{"analysis_mode":"network","usb_monitor_only":false,
       "interface_id":"<24 ký tự hex>","authorized":true,
       "monitor_mode":false,"record_capture":false,"duration_seconds":30}'
```

Response `202` trả `job_url`. Đọc kết quả:

```bash
curl -s http://127.0.0.1:8000/api/analysis/jobs/<job_id>
```

Chế độ Wi-Fi cần thêm `network_bssid`, `monitor_mode_ack: true`,
`monitor_mode: true`, và trên Linux `usb_monitor_only: true`. Card phải đang ở
monitor trước khi gọi route này.

---

## 8. Card Wi-Fi và monitor mode

### 8.1 Cài helper đổi chế độ (một lần)

Nút **Chuyển sang Monitor** không tự chạy `iw` bằng quyền root. Nó gọi một helper
nhỏ qua `pkexec`, và helper đó phải được cài từ chính mã nguồn này:

```bash
cd /đường/dẫn/AnToanMangKhongDay
sudo install -D -o root -g root -m 0755 \
    desktop/wifi_mode_helper.py /usr/local/libexec/wifi-sentinel-mode
```

Cài lại mỗi lần `desktop/wifi_mode_helper.py` thay đổi. Helper kiểm tra chủ sở hữu
`root` và từ chối chạy nếu file hoặc thư mục cha cho phép người khác ghi.

Helper hardcode `/usr/sbin/iw`, `/usr/sbin/ip`, `/usr/bin/nmcli`. Trên
Ubuntu/Debian/Kali có `usrmerge` thì đúng. Distro đặt `ip` ở `/sbin/ip` thì sửa
dict `TOOLS` ở đầu file trước khi cài.

Helper chỉ chuyển **USB Wi-Fi** đã chọn, kiểm tra lại `ifindex` và `phy` ngay trước
mỗi lệnh, và tự khôi phục chế độ cũ nếu bước xác minh sau cùng thất bại.

### 8.2 Card nào dùng được

Không phải card "hỗ trợ monitor mode" nào cũng bắt được khung:

```bash
# 1. Driver có khai báo monitor?
iw phy phy0 info | grep -E "^\s+\* monitor"

# 2. Chuyển sang monitor rồi đếm khung thật trong 10 giây
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
sudo dumpcap -i wlan0 -a duration:10 -w /tmp/probe.pcap >/dev/null 2>&1
tshark -r /tmp/probe.pcap 2>/dev/null | wc -l
sudo ip link set wlan0 down
sudo iw dev wlan0 set type managed
sudo ip link set wlan0 up
```

Đo trên máy viết tài liệu này:

| Card | Chip | Driver | Monitor | Đo thật | Kết luận |
|---|---|---|---|---|---|
| AR9271 (USB) | Atheros AR9271 | `ath9k_htc` | có | 5454 khung / 10 s | dùng được |
| MT7921 (PCIe) | MediaTek MT7921 | `mt7921e` | có khai báo | 20 khung / 12 s, kẹt kênh 1 | không dùng để thu |

Dòng thứ hai là cái bẫy: `iw phy` khai báo `* monitor`, `iw dev set type monitor`
thành công, `dumpcap` báo link type `IEEE802_11_RADIO`, nhưng lưu lượng gần như
bằng không và card không đổi kênh theo `iw dev set freq`.

Luôn đếm khung thật bằng `dumpcap` trước khi tin vào cờ khai báo. Ngưỡng thực dụng:
vài nghìn khung mỗi 10 giây ở khu vực đông AP là bình thường; vài chục là deaf.

### 8.3 Card đang là đường ra internet

Helper từ chối đổi chế độ khi card còn kết nối Wi-Fi:

```
USB đang kết nối Wi-Fi. Ngắt kết nối trên USB trước khi chuyển sang Monitor.
```

Đây là guardrail có chủ đích. Nếu card đó là đường ra internet duy nhất, đổi sang
monitor sẽ mất kết nối. Chuẩn bị đường khác trước:

```bash
# Kiểm tra đường ra hiện tại
ip route get 1.1.1.1

# Ngắt Wi-Fi trên card sắp đổi chế độ
nmcli device disconnect wlan0

# ... chuyển monitor, chạy phiên ...

# Trả card về và kết nối lại
nmcli device set wlan0 managed yes
nmcli connection up "<tên mạng>"
```

Card thứ hai (USB rời) cho phép thu trong khi card tích hợp giữ internet. Nếu chỉ
có một card Wi-Fi, dùng **chế độ mạng** hoặc **Phân tích tệp**.

---

## 9. Hai định dạng CSV

| Định dạng trong Báo cáo | Nội dung | Cách dùng |
|---|---|---|
| **CSV dữ liệu phân tích** | Đúng 67 tên kỹ thuật theo thứ tự trong `model_features.pkl`. UTF-8, dấu phẩy, CRLF, dấu chấm thập phân, tối đa 9 chữ số có nghĩa cho float32, `?` cho giá trị thiếu. | Tải tệp có `AWID67` trong tên rồi mở trực tiếp trong **Phân tích tệp**. |
| **CSV báo cáo** | UTF-8 BOM, tiêu đề dễ đọc, nhóm thống kê, chi tiết hoặc cảnh báo. Có bảo vệ công thức bảng tính. | Xem bằng Excel. App từ chối khi dùng làm đầu vào AI. |

CSV dữ liệu lấy vector thực sự đã đưa vào mô hình, theo thứ tự khung Wi-Fi hợp lệ.
Tệp không chứa nhãn chuẩn, dự đoán, payload hay cột IP. Nhập lại cho phép tái lập
phân loại. Để phân tích lại DNS, cảnh báo theo cửa sổ thời gian hoặc nguồn gói, cần
bản capture gốc. Phiên chỉ có Ethernet/IP không xuất được CSV này.

---

## 10. Sự cố thường gặp

| Hiện tượng | Nguyên nhân | Cách sửa |
|---|---|---|
| `could not load the Qt platform plugin "xcb"` | thiếu lib Qt | `sudo apt install libxcb-cursor0 libxkbcommon-x11-0` |
| `dumpcap: permission denied` | chưa vào nhóm `wireshark` | mục 3, rồi đăng nhập lại |
| `Runtime must be inside this project's runtime/ or work/ directory` | `--runtime-dir` ngoài dự án | dùng `work/<tên>` |
| Bấm **Chuyển sang Monitor** báo *Chưa cài trình chuyển chế độ USB* | helper chưa cài | mục 8.1 |
| Bấm Monitor báo *Đã hủy hoặc chưa được hệ thống cấp quyền* | không có Polkit agent | cài `mate-polkit` (hoặc agent theo desktop), chạy trong phiên đồ hoạ, không phải SSH thuần |
| Live báo *Hãy đọc lại thiết bị và chọn USB Wi-Fi ở Monitor* | card chưa ở monitor | bấm **Đọc mạng và thiết bị**, kiểm tra dòng `wlan0 · Monitor` |
| Live chạy nhưng `samples: 0` | card deaf, hoặc sai kênh | mục 8.2 — đếm khung bằng `dumpcap` trước |
| Card tự về managed giữa phiên | NetworkManager giành lại | `nmcli device set <if> managed no` trước khi chuyển monitor |
| `"model_loaded":false` | thiếu/hỏng artifact | khôi phục `saved_models/*.pkl` từ Git, không train lại |
| Nhập CSV báo sai số đặc trưng | CSV 75 cột của bản cũ | cần **67** đặc trưng; dùng `saved_models_backup/` để đối chiếu bản cũ |
| `"status":"untrained"` ở `/api/network/model` | thiếu `saved_models/network/` | bình thường — nhánh TCP/IP chạy bằng 13 quy tắc |
| Cổng 8000 bận | phiên cũ chưa chết | `--port 8001`, hoặc `pkill -f scripts/serve.py` |
| `ModuleNotFoundError: backend` | chạy sai thư mục | `cd` về thư mục gốc dự án |
| Prediction khác lần trước / `joblib.load` lỗi | scikit-learn bị nâng | `pip install "scikit-learn==1.9.1"` |

Không mở hai `tshark`/`dumpcap` cùng đọc một interface — capture sẽ hỏng. Không mở
desktop và web cùng lúc trên cùng `runtime/`.

---

## 11. Dữ liệu và file sinh ra

| Đường dẫn | Nội dung | Đi kèm Git |
|---|---|---|
| `runtime/` | SQLite, upload, capture, báo cáo | không |
| `work/` | thư mục tạm, log, cache | không |
| `data/` | CSV AWID gốc | không |
| `saved_models/` | artifact model tin cậy | **có** |
| `saved_models_backup/` | bộ 75 đặc trưng trước đó, chỉ để đối chiếu | **có** |

Lần chạy đầu tiên nâng cấp schema SQLite lên phiên bản 5. Sao lưu toàn bộ
`runtime/` khi dịch vụ **đã dừng** nếu cần giữ lịch sử.

Ngân sách lưu trữ mặc định: 512 MiB CSV tạm, 200 MiB SQLite (tính cả WAL/SHM),
500 MiB capture, 100 MiB báo cáo.

---

## 12. Đánh giá model

Script cần cache tiền xử lý `saved_models/preprocessed_data.joblib` sinh từ
`data/AWID-CLS-R-Tst.csv`. Cache đó không đi kèm Git.

**Bước 1 — tạo cache** (cần cả hai CSV AWID, mất vài phút):

```bash
cd /đường/dẫn/AnToanMangKhongDay
ls -l data/AWID-CLS-R-Trn.csv data/AWID-CLS-R-Tst.csv
.venv/bin/python -B -c "import sys; sys.path.insert(0,'.'); \
from file_manager import prepare_awid_dataset, load_and_preprocess_data; \
assert prepare_awid_dataset(download=False); \
load_and_preprocess_data(use_cache=True); print('cache ready')"
```

Lệnh chỉ ghi cache, **không** đụng tới `wifi_ids_lgbm.pkl`.

**Bước 2 — chạy đánh giá:**

```bash
.venv/bin/python -B scripts/evaluate_model.py
```

In accuracy, macro/weighted F1, balanced accuracy, ECE, precision/recall/F1 từng
lớp, đường đánh đổi theo ngưỡng và độ bền khi thiếu đặc trưng. Ghi JSON vào
`work/evaluation.json`.

Chưa làm bước 1 thì script dừng với:

```
PredictionError: The preprocessed evaluation cache is missing
```

Đó là hành vi đúng — nó từ chối thay bằng dữ liệu tổng hợp.

Số liệu trong `saved_models/` là kết quả trên tập AWID 2, **không** phải độ chính
xác trên mạng bạn đang chạy. `training_meta.json` ghi `last_accuracy: 0.9332`,
`last_macro_f1: 0.6824`. Prediction là score chưa hiệu chỉnh, không phải xác suất
bị tấn công.

---

## 13. Quy tắc định danh

`identity-rules-v1` chạy trên mọi capture 802.11 có beacon hoặc probe response.
Mỗi phát hiện là một phát biểu kiểm chứng được về **hai** quảng bá đã quan sát,
kèm số dòng nguồn. Không suy ra gì từ im lặng, từ trường thiếu, hay từ một khung
đơn lẻ.

| Mã | Nghĩa | Mức |
|---|---|---|
| `BSSID_CHANNEL_MOVED` | Cùng BSSID quảng bá trên kênh khác lần trước | low |
| `BSSID_SECURITY_CHANGED` | Cùng BSSID công bố cấu hình bảo mật khác | high nếu hạ cấp, else medium |
| `BSSID_MULTIPLE_SSIDS` | Một BSSID quảng bá nhiều SSID | medium |
| `SSID_TWIN_SAME_CHANNEL` | Cùng SSID, cùng kênh, BSSID khác nhà sản xuất | high |
| `SSID_SECURITY_DIFFERS` | Hai BSSID cùng SSID, cấu hình bảo mật khác | high nếu hạ cấp, else medium |

Giới hạn bộ nhớ có chủ đích: 4096 BSSID, 2048 SSID, 256 phát hiện. Bộ đếm báo
phần bị loại thay vì lặng lẽ quên.

`SSID_TWIN_SAME_CHANNEL` là quy tắc bắt evil twin: cùng SSID trên cùng kênh từ
BSSID khác OUI. Cùng SSID khác kênh là dual-band hoặc mesh hợp lệ nên **không**
bị báo. AP nhiều BSSID ảo cũng sinh `BSSID_MULTIPLE_SSIDS` — cần đối chiếu cấu
hình trước khi kết luận.

---

## 14. Kiểm thử

```bash
cd /đường/dẫn/AnToanMangKhongDay
.venv/bin/python -m pytest -q
```

Kết quả trên máy viết tài liệu: **223 passed, 12 skipped, 64 subtests passed**
(khoảng 94 giây).

**12 test skip** là `tests/test_wifi_attack_demo.py` — cần `scapy`, không nằm trong
`requirements.txt` vì chỉ phục vụ bộ sinh lưu lượng trong `tools/`:

```bash
.venv/bin/python -m pip install scapy
```

Chạy theo nhóm khi cần khoanh vùng:

```bash
# Không đụng Qt
.venv/bin/python -m pytest tests/test_network_core.py tests/test_wifi_audit.py \
    tests/test_identity_rules.py tests/test_threat_policy_rules.py -q

# Qt/desktop
.venv/bin/python -m pytest tests/test_wifi_mode.py tests/test_wifi_networks.py \
    tests/test_desktop_monitor.py -q
```

`tests/test_wifi_attack_demo.py` chập chờn ở teardown Qt trên một số máy. Nếu gặp
segfault sau khi test đã pass, đó là lỗi dọn dẹp `shiboken6`, không phải test fail.

Trước khi commit, xem `git status --short`. `runtime/`, `work/`, `data/`, capture,
database và log đã nằm trong `.gitignore`, nhưng vẫn phải đọc lại danh sách file.

---

## 15. Cấu trúc thư mục

```
backend/app/          FastAPI, schema, dịch vụ phân tích, route
  core/               bộ phân tích AWID + TCP/IP, quy tắc, mô hình
    derived.py        8 đặc trưng d_* từ địa chỉ khung
    identity_rules.py quy tắc BSSID/SSID cho impersonation
    feature_schema.py kiểm tra chỉ số artifact
    data/awid2_schema.json  lược đồ publisher (features + derived)
  services/           capture, streaming, storage, diagnostics
  api/                schema request/response
desktop/              giao diện PySide6
  wireless.py         tab Giám sát mạng
  wifi_mode_helper.py helper đổi chế độ card (cài vào /usr/local/libexec)
scripts/              entrypoint: desktop.py, serve.py, evaluate_model.py
saved_models/         artifact tin cậy 67 đặc trưng (không train lại)
saved_models_backup/  artifact 75 đặc trưng trước đó, chỉ để đối chiếu
tests/                pytest
backend/app/static/   dashboard web
```

`main.py` ở thư mục gốc là luồng **huấn luyện** cũ. **Không chạy nó** — nó gọi
`evaluate_and_save()`, ghi đè `wifi_ids_lgbm.pkl` và `model_features.pkl`, và cần
`matplotlib`/`seaborn`. Model trong `saved_models/` là artifact phải giữ nguyên.
