# Runbook: demo flooding / impersonation / injection trên Wi-Fi thật

Đích: một buổi demo 12–15 phút, chạy trên card AR9271 (`wlan0`), đi từ phát khung
→ thu bằng chứng → đọc kết quả trong app. Mọi con số dưới đây đã đo trên máy này.

Card: `wlan0` (AR9271, USB). Đổi tại chỗ, **không** có `wlan0mon`.
App: `.venv/bin/python -B scripts/desktop.py --runtime-dir work/demo-runtime`
(chạy từ thư mục dự án).

---

## Phase 0 — Chuẩn bị card (2 phút)

### 0.1 Kiểm tra hiện trạng

```bash
cd /home/kali/Projects/AnToanMangKhongDay
iw dev wlan0 info | grep -E 'type|channel'
```

Kỳ vọng: `type managed`. Nếu báo `Cannot find device`, card đang bị đổi tên — chạy
`ip -br link | grep wlan` để tìm tên thật (AR9271 hay nhảy giữa `wlan0` và `wlan1`).

### 0.2 Chuyển sang monitor

```bash
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
iw dev wlan0 info | grep type        # phải ra: type monitor
```

Lệnh này **cắt mạng Wi-Fi của máy**. SSH qua Wi-Fi sẽ đứt — dùng console hoặc eth0.

### 0.3 Trả lại managed (sau khi demo xong)

```bash
sudo ip link set wlan0 down
sudo iw dev wlan0 set type managed
sudo ip link set wlan0 up
```

### 0.4 Chọn đường demo

Cùng một card **không vừa phát vừa thu**. Chọn một trong hai:

| Đường | Khi nào | Cần gì |
|---|---|---|
| **A. Ngoại tuyến** (khuyến nghị) | Demo 1 card, an toàn, tái lập được | `--write-pcap` rồi mở tệp trong **Phân tích tệp** |
| **B. Live** | Muốn thấy bảng chạy thời gian thực | Card thứ hai làm sensor, hoặc chấp nhận app dừng với `wrong_channel` |

Phần dưới hướng dẫn cả hai. Đường A là mặc định cho hội đồng.

---

## Phase 1 — Nền sạch (1 phút)

Mục đích: chứng minh bộ phân tích không báo động vô cớ. Chỉ phát probe-request
bình thường, không flood.

```bash
python3 tools/wifi_attack_demo.py probe-flood \
  --iface wlan0 --bssid 02:11:22:33:44:55 \
  --count 60 --rate 30 --write-pcap work/demo-baseline.pcap
```

Kỳ vọng trên console:

```
[+] đã ghi 60 khung → work/demo-baseline.pcap
```

Đo lại (không cần card, không cần root):

```bash
.venv/bin/python -B - <<'PY'
from collections import Counter
from backend.app.core.file_analysis import FileAnalyzer
run = FileAnalyzer().run("work/demo-baseline.pcap")
print(Counter(p.predicted_label for c in run.iter_chunks() if c.inference
              for p in c.inference.predictions))
PY
```

Kỳ vọng: `Counter({'normal': 60})`. Không một nhãn `flooding` nào — đây là điểm
tựa để hội đồng tin các bước sau.

---

## Phase 2 — Flooding (2 phút)

### 2.1 Beacon flood

```bash
python3 tools/wifi_attack_demo.py beacon-flood \
  --iface wlan0 --bssid 02:11:22:33:44:55 \
  --count 200 --rate 120 --write-pcap work/demo-flood.pcap
```

Kỳ vọng console:

```
[+] đã ghi 200 khung → work/demo-flood.pcap
```

Kỳ vọng trong app: **200/200 `flooding`**. Đây là kịch bản mạnh nhất — beacon giả
ESS + privacy, BSSID unicast, SSID tăng dần `WiFi-Sentinel-Demo-00000 … -00199`.
Bảng **Điểm truy cập** sẽ thấy 200 dòng cùng BSSID, SSID khác nhau.

Vì sao 200 khung lại tạo 200 AP: mỗi beacon mang `--vary-ssid` riêng nên bộ đếm
`(bssid, ssid, channel, freq, security)` tách thành 200 khoá.

### 2.2 Assoc flood (thêm bằng chứng flooding thứ hai)

```bash
python3 tools/wifi_attack_demo.py assoc-flood \
  --iface wlan0 --bssid 02:11:22:33:44:55 \
  --count 200 --rate 120 --write-pcap work/demo-assoc.pcap
```

Kỳ vọng: **200/200 `flooding`**.

### 2.3 Cái gì KHÔNG ra flooding — nói trước với hội đồng

Đã đo trên đúng model này, 60 khung mỗi kịch bản:

| Kịch bản | Nhãn | Ghi chú |
|---|---|---|
| beacon-flood | `flooding` 60 | mạnh |
| assoc-flood | `flooding` 60 | mạnh |
| evil-twin | `flooding` 60 | mạnh |
| probe-flood | `normal` 60 | yếu — đừng dùng làm điểm nhấn |
| auth-flood | `normal` 60 | yếu |
| deauth-flood | `normal` 60 | **AWID 2 không có lớp deauth** |
| disas-flood | `normal` 60 | như trên |
| probe-spoof | `normal` 60 | bằng chứng nằm ở cột kênh/BSSID, không ở nhãn |
| bcast-deauth | `normal` 60 | như trên |
| data-spoof | `normal` 60 | nhãn không bắt được |
| bad-mac | `normal` 60 | nhãn không bắt được |
| bssid-mismatch | `normal` 60 | nhãn không bắt được |
| eapol-inject | `normal` 60 | nhãn không bắt được |
| dup-seq | `normal` 60 | nhãn không bắt được |

Bảng này là sự thật của model, không phải lỗi tool. Model 4 lớp nhưng trên khung
tổng hợp chỉ nhả `normal` và `flooding`. **Không hứa `impersonation`/`injection`
với hội đồng** — sẽ mất uy tín ngay tại chỗ.

---

## Phase 3 — Impersonation (2 phút)

Kịch bản mạnh nhất: evil-twin cùng SSID/BSSID nhưng kênh khác. Dấu hiệu nằm ở
cột **Kênh** và **MHz**, không ở nhãn AI.

```bash
python3 tools/wifi_attack_demo.py evil-twin \
  --iface wlan0 --bssid 02:11:22:33:44:55 --ssid WiFi-Sentinel-Demo \
  --channel 6 --evil-channel 11 \
  --count 120 --rate 60 --write-pcap work/demo-twin.pcap
```

Kỳ vọng: **120/120 `flooding`**, và trong tệp có beacon kênh 11 trong khi AP thật
kênh 6 — trùng SSID, trùng BSSID, khác kênh.

Trình diễn trên app: mở **Khung và thiết bị → Điểm truy cập**, đổi bộ chọn
**Điểm truy cập** và chỉ vào hai dòng cùng `SSID` + `BSSID` nhưng `Kênh` 6 và 11.
Đó là evil-twin, đọc được bằng mắt thường, không cần AI.

### 3.1 Probe-spoof (bằng chứng phụ)

```bash
python3 tools/wifi_attack_demo.py probe-spoof \
  --iface wlan0 --bssid 02:11:22:33:44:55 \
  --count 120 --rate 60 --write-pcap work/demo-spoof.pcap
```

Kỳ vọng nhãn: `normal` 120. Bằng chứng: probe-response phát đi mà không có
probe-request tương ứng, đích là 120 MAC khác nhau. Chỉ vào cột **Đích** trong
bảng khung — 120 địa chỉ, không lặp.

---

## Phase 4 — Injection (2 phút)

```bash
python3 tools/wifi_attack_demo.py injection \
  --iface wlan0 --bssid 02:11:22:33:44:55 \
  --count 300 --rate 100 --write-pcap work/demo-inject.pcap
```

`injection` là **nhóm 4 kịch bản** (`bad-mac`, `bssid-mismatch`, `eapol-inject`,
`dup-seq`; `replay` bị bỏ qua khi không có `--replay-file`), nên `--count 300`
sinh **1200 khung**:

```
[i] bỏ qua replay: chưa có --replay-file
[+] đã ghi 1200 khung → work/demo-inject.pcap
```

Kỳ vọng nhãn: `normal` 1200. **Đây là chỗ phải nói thẳng**: AWID 2 không có đặc
trưng cho "khung chèn", nên nhãn AI không phải bằng chứng. Bằng chứng là cấu trúc
khung, đọc trong **Khung 802.11**:

| Kịch bản | Bằng chứng nhìn thấy được | Cột/bảng |
|---|---|---|
| `bad-mac` | addr2 = `01:80:c2:00:00:00` (multicast) là nguồn deauth | Nguồn |
| `bssid-mismatch` | addr3 khác BSSID, tăng dần mỗi khung | BSSID |
| `eapol-inject` | EAPOL-Key type 2, protected bit, không có 4-way | Loại = Data |
| `dup-seq` | seq cố định `0x7FF` trên 60 probe-response | Subtype + đếm |

Cách chỉ: bảng **Khung 802.11** → gõ `01:80:c2:00:00:00` vào ô tìm → **Xem**.
Còn đúng các khung `bad-mac`. Đây là bằng chứng độc lập với model.

### 4.1 Nhóm malformed — tách riêng, chỉ khi muốn demo fail-closed

```bash
python3 tools/wifi_attack_demo.py malformed \
  --iface wlan0 --bssid 02:11:22:33:44:55 \
  --count 30 --rate 15 --write-pcap work/demo-malformed.pcap
```

Mở tệp này trong **Phân tích tệp** sẽ bị **từ chối cả tệp** với thông điệp
`Khung 1 không đủ điều kiện AWID 2.` Đó là hành vi đúng: bộ đọc fail-closed thay vì
đoán. Đừng trộn nhóm này với `all`.

---

## Phase 5 — Quét trong app

### Đường A — Ngoại tuyến (khuyến nghị)

1. Sinh tệp gộp đủ 4 nhóm, có dấu thời gian thật:

```bash
python3 tools/wifi_attack_demo.py all \
  --iface wlan0 --bssid 02:11:22:33:44:55 \
  --count 200 --rate 80 --write-pcap work/demo-generated.pcap
```

Kỳ vọng:

```
[+] đã ghi 2800 khung → work/demo-generated.pcap
```

Tệp trải **~35 giây** thời gian thật (2800 khung / 80 khung/s), nên tab Phát lại
chạy đúng nhịp, không dồn vào một giây.

2. Mở app:

```bash
.venv/bin/python -B scripts/desktop.py --runtime-dir work/demo-runtime
```

3. Trong app: **Phân tích tệp** → kéo `work/demo-generated.pcap` vào ô
   **1. Chọn dữ liệu** (hoặc bấm ô đó để chọn tệp).
   - Để **Tự nhận diện** ở mục *Phương pháp phân tích*.
4. Thẻ **2. Kiểm tra tương thích** hiện kết quả. Kỳ vọng: trạng thái đạt, schema
   `AWID 2 / AWID-CLS-R`, 2800 mẫu. Nếu báo lỗi, **đừng bấm tiếp** — đọc dòng lỗi.
5. Bấm **Bắt đầu phân tích**.
6. Kỳ vọng kết quả: **2800 mẫu, 600 `flooding`, 2200 `normal`** — đúng số đo thật
   của bộ 200 khung/kịch bản.
7. Bấm **Tạo báo cáo** ở thẻ kết quả để ra PDF/CSV cho hội đồng.

### Đường B — Live: tool phát, app đang quét

Đây là đường bạn muốn: app **Giám sát mạng → Thu trực tiếp (Live)** đang chạy, tool
phát khung, app bắt và gắn nhãn ngay trên bảng.

Trước khi bắt đầu, phải biết một điều về phần cứng của bạn:

```bash
iw phy phy1 info | sed -n '/valid interface combinations/,/^$/p'
```

Kết quả trên máy này:

```
* #{ managed, P2P-client } <= 2, #{ AP, mesh point, P2P-GO } <= 2,
  total <= 2, #channels <= 1
```

`#channels <= 1` nghĩa là **một card chỉ giữ được một kênh**. AR9271 không có
cách nào vừa phát vừa thu hai kênh cùng lúc. Vì vậy:

- Tool **giữ nguyên kênh** card đang dùng, không `iw set channel` (`--live-monitor`
  làm việc này).
- Tool **bỏ kịch bản evil-twin** khi ở chế độ này, vì evil-twin cố tình đổi sang
  kênh khác và sẽ làm app dừng với `wrong_channel`.
- Tool **tự kiểm tra loopback** trước khi phát: gửi 40 beacon rồi đếm xem card có
  thu lại được chính chúng không. Có driver lặp khung TX vào monitor socket, có
  driver không. Con số đó quyết định demo có chạy được hay không.

#### B1. Bật Live trong app

1. **Giám sát mạng** → tab **Thu trực tiếp (Live)**.
2. **Thiết bị thu**: chọn card USB.
3. Bấm **Chuyển sang Monitor** nếu nút còn hiện; đợi nhãn đổi thành `Monitor`.
4. **Mạng Wi-Fi**: để trống. **BSSID**: `02:11:22:33:44:55` (gõ tay được).
5. **Tần số đối chiếu (MHz)**: xoá trắng. Điền số vào đây là app sẽ so
   `radiotap.channel.freq` và dừng với `wrong_channel` ngay khi lệch.
6. Tick cả hai ô:
   - *Tôi được phép giám sát thụ động mạng đã chọn*
   - *Tôi hiểu card có thể mất kết nối và cần khôi phục sau khi dừng*
7. Bấm **Bắt đầu giám sát**.

#### B2. Đọc kênh card đang giữ — quan trọng nhất

App không tự đặt kênh. Kênh do card giữ từ trước. Đọc nó:

```bash
iw dev wlan0 info | grep channel
```

Ví dụ ra `channel 6 (2437 MHz)`. Con số đó là `CHANNEL` bạn phải truyền cho tool.
Truyền sai thì tool dừng ngay với thông báo `app đăng ký kênh ... ` thay vì phát mù
rồi làm app chết.

#### B3. Phát khung trong lúc app đang Live

```bash
cd /home/kali/Projects/AnToanMangKhongDay
sudo LIVE=1 CHANNEL=6 tools/demo_wifi.sh wlan0 02:11:22:33:44:55 flooding --count 150 --rate 80
```

`LIVE=1` làm ba việc:

- Không mở `tshark` thứ hai (app đã tự thu bằng `dumpcap`; mở thêm chỉ tranh khung
  và đẻ ra file thừa).
- Truyền `--live-monitor` cho tool: giữ kênh, bỏ evil-twin, kiểm tra loopback.
- Không ghi `work/demo-wifi.pcap` — bằng chứng nằm trong phiên Live của app.

Console kỳ vọng, đọc từng dòng:

```
[i] LIVE=1: app đang tự thu; bỏ qua tshark, chỉ phát khung.
[+] loopback: thu lại 40/40 khung tự phát — app sẽ thấy dữ liệu.
[+] beacon-flood: 150 khung @ 80/s kênh 6 → wlan0
...
[+] đã gửi 900 khung trong 11.2s (80.3 khung/s)
```

Nếu dòng thứ hai là `[!] card KHÔNG tự thu khung nó vừa phát (0/40)` thì dừng lại:
card này không loopback được, app sẽ không thấy gì. Chuyển sang Đường B2 (phát lại),
hoặc cắm card thứ hai làm sensor.

**Đã đo trên máy này (AR9271, `wlan0`, kênh 6):**

- `loopback: 40/40` — driver lặp khung TX vào monitor socket.
- 240 khung phát ra, tshark bắt song song bằng đúng BPF `wlan host <BSSID>` mà
  `streaming.py:333` dùng → **480 khung thu được** (240 của ta + 240 nhiễu trùng
  BSSID), **0 khung bị bỏ**.
- Chạy `FileAnalyzer` trên chính capture đó: **480 mẫu, 480 dự đoán, 0 insufficient**,
  gồm **240 `flooding` / 240 `normal`**.

Nghĩa là đường Live một card chạy được thật, không phải lý thuyết.

Nếu tool dừng với:

```
live-monitor: card đang ở kênh 11, app đăng ký kênh 6. Thêm --channel 11 ...
```

thì đọc lại kênh ở B2 và truyền đúng số. Đây là guard, không phải lỗi.

#### B4. Xem app quét ra

Trong lúc tool đang phát, nhìn bảng **Khung LIVE**: cột `#`, `Giờ máy`, `Nguồn`,
`Đích`, `Loại`, `Byte`, `dBm`, `AI` chạy liên tục, các dòng `flooding` hiện màu.

Sau khi phát xong, bấm **Mở phiên mạng** (hoặc **Giám sát mạng** → nút mở phiên)
để sang **Wi-Fi · Khung và thiết bị**:

- **Khung 802.11**: từng khung với `BSSID`, `SSID`, `Kênh`, `RSSI`, nhãn `AI`.
- **Điểm truy cập**: chỉ vào các dòng cùng BSSID, SSID khác nhau (beacon-flood).
- **Địa chỉ thiết bị**: số MAC nguồn tăng vọt (assoc-flood 150 MAC).

#### B5. Kịch bản nào chạy được ở Live

`--live-monitor` bỏ evil-twin, còn lại:

```bash
# Flooding — mạnh nhất, nhãn flooding
sudo LIVE=1 CHANNEL=6 tools/demo_wifi.sh wlan0 02:11:22:33:44:55 flooding --count 200 --rate 120

# Impersonation (evil-twin bị bỏ, còn probe-spoof/bcast-deauth/data-spoof)
sudo LIVE=1 CHANNEL=6 tools/demo_wifi.sh wlan0 02:11:22:33:44:55 impersonation --count 150 --rate 80

# Injection — nhãn vẫn normal, bằng chứng đọc ở bảng khung
sudo LIVE=1 CHANNEL=6 tools/demo_wifi.sh wlan0 02:11:22:33:44:55 injection --count 150 --rate 80
```

Muốn demo evil-twin thật: **dừng Live trước**, đổi kênh card bằng
`sudo iw dev wlan0 set channel 11`, mở lại Live, rồi chạy evil-twin. Hoặc dùng
Đường A với `--write-pcap` và chỉ vào cột `Kênh` 6 / 11 trong bảng **Điểm truy cập**.

### Đường B2 — Phát lại (không cần card, không cần root)

Đây là cách "giống Live" nhất mà vẫn tái lập được:

1. **Giám sát mạng** → tab **Phát lại (Replay)**.
2. **Bản ghi đã lưu** → **Thêm bản ghi** → chọn `work/demo-generated.pcap`.
3. **Tốc độ**: `1×` (2800 khung trải 35 giây).
4. Bấm **Bắt đầu phát lại**. Bảng khung chạy dần theo đúng nhịp thời gian thật.
5. Bấm **Mở phiên mạng** để sang trang **Lưu lượng mạng** xem luồng/DNS/thiết bị.

---

## Phase 6 — Đọc bằng chứng cho hội đồng

Thứ tự nói, mỗi bước một câu:

1. **Bảng khung** (cột `#`, `Giờ máy`, `Nguồn`, `Đích`, `Loại`, `Byte`, `dBm`, `AI`):
   chỉ vào dòng có `AI = flooding`.
2. **Wi-Fi · Khung và thiết bị** (mở từ nút **Mở khung và XAI**):
   - **Khung 802.11**: từng khung, có cột `BSSID`, `SSID`, `Kênh`, `RSSI`.
   - **Điểm truy cập**: nhóm theo Beacon/Probe Response có ESS. Chỉ vào 200 dòng
     cùng BSSID nhưng SSID khác nhau (beacon-flood), và cặp kênh 6 / 11 (evil-twin).
   - **Địa chỉ thiết bị**: số MAC nguồn tăng vọt (assoc-flood 200 MAC).
   - **Biểu đồ**: chọn *Loại khung · số khung* để thấy beacon dồn cục.
3. **Mở khung và XAI** trên một dòng `flooding`: hiện lý do từng đặc trưng.
4. **Đưa mẫu vào báo cáo** để ghim bằng chứng.
5. **Báo cáo** → **Tạo báo cáo** → xuất PDF.

Câu chốt nên nói: *"AI gắn nhãn 600 khung flooding. Với deauth và injection, model
AWID 2 không có lớp tương ứng, nên bằng chứng là cấu trúc khung — chúng tôi đọc
trực tiếp addr2, addr3, EAPOL và sequence, không phụ thuộc nhãn."*

---

## Failure modes — gặp thì làm gì

| Triệu chứng | Nguyên nhân | Xử lý |
|---|---|---|
| `sudo: tools/demo_wifi.sh: command not found` | đang ở `~`, không ở thư mục dự án | `cd /home/kali/Projects/AnToanMangKhongDay` rồi chạy lại |
| `can't open file '/home/kali/tools/...'` | như trên | như trên |
| `wlan0 đang ở chế độ managed` | chưa Phase 0.2 | chạy 3 lệnh `ip link` + `iw set type monitor` |
| `tshark: Permission denied` | bản wrapper cũ, hoặc `sudo -i` rồi chạy trực tiếp (mất `SUDO_USER`) | chạy `sudo tools/demo_wifi.sh ...` từ shell thường; bản hiện tại đã `sudo -u $SUDO_USER` |
| Live dừng, lỗi `wrong_channel` | ô **Tần số đối chiếu** có số, tool đổi kênh | xoá trắng ô đó, hoặc `KEEP_CHANNEL=1` |
| Live chạy nhưng bảng trống | 1 card không tự thu khung mình phát | dùng Đường A hoặc B2 |
| `không mở được raw socket` | thiếu `sudo` | thêm `sudo` |
| PCAP rỗng | tshark chưa kịp mở interface | chạy lại; wrapper đã chờ 0.7 s |
| App báo `Khung 1 không đủ điều kiện AWID 2` | đang mở tệp nhóm `malformed` | tách riêng, chỉ demo fail-closed |
| `[!] card KHÔNG tự thu khung nó vừa phát (0/40)` | driver không loopback TX vào monitor socket | dùng Đường A hoặc B2; Live thật cần card thứ hai |
| `live-monitor: card đang ở kênh X, app đăng ký kênh Y` | truyền `CHANNEL` sai | đọc `iw dev wlan0 info \| grep channel` rồi truyền đúng |
| Live + tool cùng lúc chỉ thấy khung lạ, không thấy khung tool phát | 1 card, 1 kênh, không loopback | như trên |
| `probe-flood` ra toàn `normal` | model không bắt probing | đừng dùng làm điểm nhấn; dùng beacon-flood/assoc-flood |
