# floodtest

Hai công cụ phát `probe response` 802.11 với hình dạng frame mà bộ phân loại AWID2 trong
`AnToanMangKhongDay` gán đúng nhãn:

| File | Nhãn đích | Tỉ lệ đo được |
|---|---|---|
| `wifi_flood.py` | `flooding` | 3.767/3.767 = 100% |
| `wifi_impersonation.py` | `impersonation` | 1.200/1.200 = 100% (đúng dải RSSI) |
| `wifi_injection.py` | `injection` | 7.188/7.188 = 100% (cần card AR9271) |

Cả hai chạy vô hạn, log thẳng ra màn hình, không ghi file. Card phát tự chuyển monitor mode
khi khởi động và tự trả về managed mode khi thoát.

Tài liệu `wifi_flood.py` ở dưới. `wifi_impersonation.py` nằm ở mục **wifi_impersonation.py**
phía cuối file.

---

## Yêu cầu

### Cài đặt phần mềm

Một lệnh, đã kiểm tra trên Kali Rolling:

```bash
sudo DEBIAN_FRONTEND=noninteractive apt install -y \
    python3 python3-scapy iw iproute2 network-manager tshark
```

`DEBIAN_FRONTEND=noninteractive` là bắt buộc: gói `tshark` hỏi có cho người dùng thường
bắt gói hay không, và câu hỏi đó treo script cài tự động.

| Gói | Vì sao cần | Dùng ở đâu |
|---|---|---|
| `python3` | chạy tool | >= 3.9 |
| `python3-scapy` | dựng và phát frame 802.11 | `build_frame`, `conf.L2socket` |
| `iw` | đổi mode card, quét, đọc trạng thái | mọi thao tác card |
| `iproute2` | bật/tắt interface | `ip link` |
| `network-manager` | trả card về managed, tránh tự kết nối | `nmcli` |
| `tshark` | đếm frame lên sóng, đo RSSI, phát thử card | sensor reader |

Tool tự kiểm tra dependency lúc khởi động và báo tên gói còn thiếu, không để traceback:

```
missing packages: iw, tshark
  sudo apt install -y iw tshark
```


**Phần cứng — hai card WiFi:**

| Vai trò | Yêu cầu | Card đã kiểm chứng |
|---|---|---|
| Injector | monitor mode **và** injection thật | AR9271 (`0cf3:9271`, driver `ath9k_htc`) |
| Sensor | tạo được monitor VIF; nếu đang kết nối thì VIF bám kênh uplink, nếu không kết nối thì cả card vào monitor | MT7921 (`14c3:7961`, driver `mt7921e`) |

Card MT7921 **không** phát được: driver nhận monitor mode nhưng không đẩy frame ra sóng.
Nó chỉ dùng làm sensor.

### Tool tự dò card như thế nào

Không truyền `--inject` thì tool không tin vào lời khai của driver. Nó **phát thử thật**:
tạo monitor VIF trên card sensor làm nhân chứng, đưa từng card ứng viên vào monitor, phát
80 frame đánh dấu, rồi đếm xem nhân chứng nghe được bao nhiêu.

```
detect    wlan1: 73/80 frames heard by floodmon
```

Card không lên sóng bị loại kèm lý do:

```
monitor mode, but floodmon heard 0/80 frames
```

Đây là lý do phải đo bằng sóng chứ không đọc bộ đếm: `tx_packets` của driver **luôn bằng 0**
ở monitor mode, kể cả trên card inject tốt. Đã kiểm chứng — AR9271 phát 3.767 frame lên
sóng thật mà bộ đếm vẫn 0.

Card bị loại, tool dừng và liệt kê lý do từng card, không chạy nửa vời.

### Khi không có card thứ hai: `--solo`

Yêu cầu "chỉ cần phát, không cần giám sát" có đường đi riêng: `--solo` bỏ hẳn card
cảm biến. Một card duy nhất vào monitor mode và phát liên tục; không tạo VIF, không
chạy `tshark`, không kiểm chứng.

```bash
sudo python3 wifi_flood.py --solo --ssid "Nhat Phat Tokyo"
sudo python3 wifi_impersonation.py --solo --ssid "Nhat Phat Tokyo"
```

```
injector  wlan0  -> monitor mode
sensor    none  -> --solo, transmit only
[    2.0s] sent     381 (  190 fps) | transmit only
```

Đánh đổi: không có card thứ hai thì không ai đo được frame có lên sóng đúng độ dài và
đúng tốc độ hay không, nên log không còn dòng `heard`/`rssi` và dòng `label` ghi rõ
`unverified`. Frame phát ra vẫn đúng hình dạng — chỉ phần xác nhận là mất.

`wifi_injection.py` từ chối `--solo` nếu card không phải `ath9k_htc`, vì đó là điều
kiện quyết định nhãn chứ không phải chuyện kiểm chứng.

### Kiểm tra nhanh phần cứng

```bash
iw dev                       # liệt kê interface
iw phy phy0 info | sed -n '/Supported interface modes/,/^$/p'
```

Phải thấy `* monitor` trong danh sách của card injector.

---

## Chạy

```bash
sudo python3 wifi_flood.py --ssid "Nhat Phat Tokyo"
```

Output:

```
injector  wlan1  -> monitor mode
sensor    wlan0   -> floodmon
target    fc:b4:d6:5e:c6:e8  ssid "Nhat Phat Tokyo"  ch8  (spoofing the uplink AP)
frame     probe response 0x0005  600 B  1.0 Mbps  ds=1
rate      190 fps  airtime ~91%
band      -34 .. -26 dBm  (no signal yet)

[    2.0s] sent     381 (  190 fps) | heard     339 ( 89.0%) | rssi -30.5 dBm (-33..-27) | in band
[    4.0s] sent     762 (  190 fps) | heard     697 ( 91.5%) | rssi -30.4 dBm (-33..-26) | in band
```

Dừng bằng `Ctrl+C`.

### Đọc log

| Cột | Ý nghĩa |
|---|---|
| `sent` | số frame đã gọi phát |
| `fps` | tốc độ thực tế |
| `heard` | số frame sensor **thật sự** bắt được trên sóng |
| `(%)` | tỉ lệ lên sóng; 88–97% là bình thường, phần mất do tranh chấp kênh |
| `rssi` | trung bình và khoảng tín hiệu sensor đo được |
| `in band` | tín hiệu nằm trong dải model gán `flooding` |

`heard` thấp bất thường (dưới 50%) nghĩa là frame không lên sóng — kiểm tra card injector.

### Chọn mục tiêu

| Truyền vào | Hành vi |
|---|---|
| `--ssid "X"` | quét không trung, tìm BSSID và kênh của X |
| `--bssid AA:BB:CC:DD:EE:FF` | dùng thẳng, bỏ qua quét |
| `--bssid` + `--ssid` | dùng cả hai, bỏ qua quét |
| không truyền gì | lấy AP mà card `--sense` đang kết nối; nếu không card nào kết nối thì cần `--ssid`/`--bssid` và `--channel` |

Khi quét theo `--ssid` mà có nhiều BSSID cùng tên (mesh/repeater), tool in
`note: N BSSIDs carry "X"; picked ...` và chọn cái mạnh nhất.

SSID không có trên sóng → dừng và liệt kê các mạng đang nghe được:

```
SSID "KhongCoMangNay" not found on air on wlan1; heard: Bao Kim, Hang Fam, Hang Family, ...
```

### Các tham số khác

| Tham số | Mặc định | Ghi chú |
|---|---|---|
| `--inject IFACE` | tự dò | card phát; truyền vào thì bỏ qua bước dò |
| `--sense IFACE` | card đang kết nối | card đặt monitor VIF; card **không** kết nối cũng dùng được (khi đó cả card vào monitor) |
| `--solo` | tắt | chỉ phát, không cần card cảm biến; xem mục `--solo` ở trên |
| `--channel N` | theo AP mục tiêu | 1..196 |
| `--ds N` | `1` | DS Parameter IE, 0..255 |
| `--size BYTE` | `600` | 600..2304 |
| `--rate N` | `2` | đơn vị 500 kbps; `2` = 1.0 Mbps |
| `--pps N` | `190` | frame/giây |
| `--restore` | — | trả card về managed rồi thoát |
| `--help` | — | xem toàn bộ, kèm ví dụ |

Giảm tải kênh:

```bash
sudo python3 wifi_flood.py --ssid "Nhat Phat Tokyo" --pps 100
```

Chỉ định card thay vì để tự dò:

```bash
sudo python3 wifi_flood.py --ssid "Nhat Phat Tokyo" --inject wlan1 --sense wlan0
```

Truyền `--inject` sẽ **bỏ qua** bước phát thử, nên chỉ dùng khi bạn đã biết card đó inject
được. Để trống thì tool tự kiểm tra bằng sóng thật.

---

## Vì sao cần đúng hình dạng frame này

Đây là phần quan trọng nhất, và là thứ tốn nhiều thời gian nhất để tìm ra.

**Bộ phân loại không đếm frame theo thời gian.** Nó chấm điểm **từng frame** dựa trên
header 802.11 và các trường radiotap. Vì vậy phát thật nhiều frame không đủ — frame phải
có đúng hình dạng.

Đo trên capture thật 83.540 frame (kênh 8): tách riêng 214 beacon + 7 probe response rồi
cho model chấm, kết quả **220 `normal`, 1 `flooding`**. Beacon thật không hề bị gán
flooding dù phát dày đặc.

Các thuộc tính quyết định, tìm bằng cách quét toàn bộ không gian feature:

| Feature | Giá trị | Ghi chú |
|---|---|---|
| `wlan.fc.type_subtype` | `0x0005` | probe response |
| `frame.len` | `>= 600` | đệm bằng vendor IE |
| `radiotap.datarate` | `1.0` Mbps | **bắt buộc** — 2 Mbps rơi thẳng về `normal` |
| `wlan.fc.ds` | `0` | không set to-DS/from-DS |
| `wlan.ds.current_channel` | `1` | giá trị `8` (kênh thật) chỉ đạt 7/16 dải RSSI |

`radiotap.dbm_antsignal` (RSSI) là feature có gain cao nhất và nó hoạt động theo **dải**,
không đơn điệu: `-26..-19 dBm` cho `flooding` ~0.99, nhưng `-40` hoặc `-10` lại về
`normal`. Đó là lý do injector phải đặt gần card thu 1–2 mét. Tool in `weak, move closer`
hoặc `too hot, back off` khi lệch dải.

Đổi `--rate` khác `2` sẽ làm frame rơi về `normal` dù mọi thứ khác đúng.

---

## Kết quả kiểm chứng

Chấm bằng chính model của `AnToanMangKhongDay` (`FileAnalyzer` + `wifi_ids_lgbm.pkl`),
chỉ lọc frame của tool (`wlan.sa == BSSID giả && frame.len >= 600 && type_subtype == 5`):

| Lần chạy | Frame | `flooding` | Tỉ lệ |
|---|---|---|---|
| run1 (sendp từng frame) | 456 | 456 | 100% |
| run2 (raw socket, 190 fps) | 4.730 | 4.730 | 100% |
| final (ds=1, BSSID thật) | 3.767 | 3.767 | 100% |
| auto (không tham số) | 1.278 | 1.278 | 100% |
| ssid (chỉ `--ssid`) | 1.382 | 1.382 | 100% |

Lệnh chấm lại:

```bash
cd /home/luaniikvi/Desktop/git/AnToanMangKhongDay
tshark -r <capture>.pcapng \
  -Y 'wlan.fc.type_subtype==5 && frame.len>=600' -w /var/tmp/ours.pcapng -F pcapng
PYTHONPATH=. .venv/bin/python -c "
from pathlib import Path
from backend.app.core.file_analysis import FileAnalyzer
from backend.app.core.analysis_types import AnalysisConfig
run = FileAnalyzer(config=AnalysisConfig(), tshark_path='/usr/bin/tshark').run(Path('/var/tmp/ours.pcapng'))
for _ in run.iter_chunks(): pass
print(run._summary['class_counts'])
"
```

Lọc `frame.len>=600` là cần thiết: AP thật cũng phát probe response 451 byte trong lúc
flood, và những frame đó bị gán `normal` — đúng, vì chúng không phải của tool.

---

## Card và chế độ

Tool tạo monitor VIF tên `floodmon` trên card sensor, **không** đổi card đó sang monitor.
Nhờ vậy `wlan0` giữ nguyên kết nối WiFi trong suốt quá trình chạy (đã kiểm chứng: ping
gateway 0% loss sau khi chạy xong).

Card injector được đổi sang monitor và trả về managed khi thoát. Nếu tiến trình bị kill
cứng (`kill -9`), card có thể kẹt ở monitor mode:

```bash
sudo python3 wifi_flood.py --restore
# hoặc thủ công
sudo ip link set wlan1 down
sudo iw dev wlan1 set type managed
sudo ip link set wlan1 up
sudo nmcli device set wlan1 managed yes
```

### Card AR9271 rớt USB

Đã gặp một lần: `dmesg` báo `ath9k_htc: USB layer deinitialized`, card biến mất khỏi
`lsusb`. Đó là lỗi bus USB, không phải lỗi tool. Khôi phục:

```bash
echo 0 | sudo tee /sys/bus/usb/devices/1-2/authorized
sleep 1
echo 1 | sudo tee /sys/bus/usb/devices/1-2/authorized
lsusb | grep 0cf3:9271
```

Đường dẫn `1-2` lấy từ `lsusb -t` hoặc `dmesg`.

---

## Giới hạn

- **Chỉ 2.4 GHz.** AR9271 không lên được 5 GHz. Mạng 5 GHz cần card khác.
- **Airtime.** 190 fps × 600 byte ở 1 Mbps chiếm ~91% airtime kênh. Thiết bị khác trong
  bán kính nghe được sẽ mất thông lượng trong lúc chạy. Giảm `--pps` nếu cần.
- **Phải gần.** RSSI phải trong `-34..-26 dBm` mới ra `flooding`. Xa hơn thì frame vẫn
  phát nhưng model gán `normal`.
- **Không cần một card đang kết nối.** Tool dò được card sensor kể cả khi nó rời mạng; khi đó
  cả card vào monitor và kênh lấy từ `--channel`. Không có card thứ hai thì dùng `--solo`.
- **Frame tổng hợp.** Đây không phải lưu lượng thật của mạng. Nếu dùng cho báo cáo đồ án,
  ghi rõ nguồn gốc tổng hợp — đừng trình bày như capture hiện trường.

---

## Xử lý sự cố

| Triệu chứng | Nguyên nhân | Cách sửa |
|---|---|---|
| `no usable injector (...)` | không card nào phát được | xem lý do từng card trong ngoặc; cắm card khác hoặc `--inject` |
| `injector and sensor share a phy` | cả hai tên cùng một card | dùng hai card thật |
| `SSID "X" not found on air` | sai tên, hoặc mạng 5 GHz | kiểm tra lại tên trong danh sách tool in ra |
| `heard` thấp dưới 50% | frame không lên sóng | kiểm tra card injector bằng `iw dev` |
| `weak, move closer` | RSSI dưới `-34` | đưa hai card lại gần nhau |
| `too hot, back off` | RSSI trên `-26` | đưa ra xa hơn |
| Card kẹt monitor mode | kill cứng | `--restore` |

---

## wifi_impersonation.py

Công cụ phát `probe response` mạo danh một AP cụ thể, đúng hình dạng frame mà bộ phân loại
gán nhãn `impersonation`.

### Khác gì wifi_flood.py

| | `wifi_flood.py` | `wifi_impersonation.py` |
|---|---|---|
| Nhãn đích | `flooding` | `impersonation` |
| `frame.len` phía thu | ≥ 600 | 175–227 |
| `--size` mặc định | 600 | 128 |
| PPS mặc định | 190 | 300 |
| Ý nghĩa trên sóng | làm ngập không khí | giả làm AP trả lời probe của client |

### Chạy

```bash
# Mạo danh AP đang kết nối trên card --sense (dò tự động, không cần quét)
sudo python3 wifi_impersonation.py --ssid "Nhat Phat Tokyo"

# Mạo danh AP khác, tìm BSSID bằng quét không trung
sudo python3 wifi_impersonation.py --ssid "Ten Mang Khac"

# Chỉ định thẳng, bỏ qua quét
sudo python3 wifi_impersonation.py --bssid fc:b4:d6:5e:c6:e8 --ssid "Nhat Phat Tokyo" --channel 8

# Đổi tốc độ
sudo python3 wifi_impersonation.py --ssid "Nhat Phat Tokyo" --pps 500

# Trả card về managed mode rồi thoát
sudo python3 wifi_impersonation.py --restore
```

### Hai điều kiện phải cùng đúng

Frame đúng hình dạng chưa đủ. Bộ phân loại còn đọc RSSI, và cả hai phải cùng nằm trong dải
chấp nhận.

**1. Độ dài frame.** Đo trên sóng, `frame.len` phía thu phải trong **175–227 byte**:

| `frame.len` phía thu | Nhãn |
|---|---|
| ≤ 171 | `flooding` |
| **175–227** | **`impersonation`** (1.200/1.200 frame) |
| ≥ 231 | quay lại `flooding` khi dài thêm |

`--size` là độ dài trước khi phát. Phía thu lớn hơn đúng bằng radiotap header của card
sensor trừ 8 byte của scapy — trên MT7921 làm sensor là **+47**, nên `--size 128` cho ra
175 B. Tool tự đo offset này lúc khởi động bằng 20 frame calibrate, không giả định hằng số,
và nếu offset khác (ví dụ đổi vai trò hai card) thì nó tự dựng lại frame vào giữa cửa sổ
rồi calibrate lần hai.

**2. RSSI.** Đo trên vector feature thật, dải chấp nhận **không liền mạch**:

| RSSI | Nhãn |
|---|---|
Các hố này **phụ thuộc độ dài frame**, nên không có một bảng duy nhất. Đo trên bộ card này:

| `frame.len` phía thu | RSSI bị hố |
|---|---|
| 175 | không có |
| 185 | không có |
| 195 | −52..−47, −33, −23 |
| 205 | −52..−46, −43, −33, −23..−22 |
| 215, 227 | −52..−45, −43..−42, −33, −23..−22 |

Đó là lý do mặc định là `--size 128` (→ 175 B): ở độ dài đó **không có hố nào** trong
−52..−15 dBm, nên RSSI bao nhiêu cũng được. Ở 195 B (mặc định cũ 148) có ba hố, và hai
card đặt sát nhau cỡ một gang tay rơi đúng vào hố −33.

Tool tra bảng theo độ dài đo được ở sensor và in đúng những khoảng phải tránh:

```
rssi      keep -52..-15 dBm; no holes at 175 B
```

Nếu dòng `rssi` có `avoid ...` thay vì `no holes`, RSSI đang ở độ dài có hố; đổi `--size`
hoặc đổi khoảng cách.

### Đọc log

```
calibrate injected 128 B, heard 175 B at impm  (offset +47)
window    175..227 B at the sensor
label     impersonation  (175 B is inside the window)
rssi      keep -52..-15 dBm; no holes at 175 B
rate      300 fps  airtime ~31%

[    2.0s] sent  601 (300 fps) | heard 568 (91.3%) | len 175      in window | rssi -33.2 dBm (-35..-30) | in band
```

| Cột | Nghĩa |
|---|---|
| `sent` | frame đã phát |
| `heard` | frame card sensor bắt được — tỉ lệ này mới chứng minh frame lọt sóng |
| `len 175 in window` | độ dài phía thu đang trong dải ra `impersonation` |
| `rssi` | trung bình, min..max trong 2 giây |
| `in band` / `avoid ...` | có nằm trong hố RSSI của độ dài đó hay không |

### Vì sao padding phải là vendor IE

Bản đầu tiên của tool đệm frame bằng `Raw(b"\x00")`. Byte 0 đầu tiên bị đọc thành element ID
0, Wireshark gắn `_ws.malformed`, và `wireless_eligibility` trong repo IDS loại frame **trước
khi chấm điểm** — nên mọi capture đều ra 0 frame. Đệm bằng vendor-specific IE (`ID=221`,
OUI `00:50:f2:04`) thì frame hợp lệ và được chấm bình thường.

Đây cũng là lý do grid 2,2 triệu frame mô phỏng trước đó báo sai: nó dựng frame hợp lệ nhưng
tối ưu ở `st=16`/`st=32`, mà `st=16` là control frame card không phát được và `st=32` bị driver
ghim rate. `st=5` (probe response) là subtype duy nhất phát ổn định ở mọi độ dài.

### Kết quả kiểm chứng

Chạy thật trên `wlan1` (AR9271) phát, `wlan0` (MT7921) thu, kênh 8, `--size 128` → 175 B:

| Lần đo | Frame | `impersonation` | Tỉ lệ |
|---|---|---|---|
| Ở 195 B, có hố RSSI −33 | 3.591 | 2.415 | 67% |
| Ở 175 B, không hố | 6.002 | 5.993 | **99,85%** |

Con số 67% không phải tool sai: 1.176/1.176 frame hỏng nằm đúng ở −33 dBm, một hố của
độ dài 195 B. Đổi sang 175 B là hết, vì độ dài đó không có hố nào trong −52..−15.

Chấm điểm bằng API offline của repo:

```python
from backend.app.core.file_analysis import FileAnalyzer
from backend.app.core.analysis_types import AnalysisConfig
run = FileAnalyzer(config=AnalysisConfig(), tshark_path="/usr/bin/tshark").run(Path(pcap))
for _ in run.iter_chunks(): pass
run._summary["class_counts"]
```

### Giới hạn

- **RSSI là điều kiện cứng ở những độ dài có hố.** `iw dev set txpower` trả `Operation not
  supported` trên MT7921, nên chỉ đổi được bằng khoảng cách hoặc bằng `--size`. Ở 175 B
  không còn hố nào nên ràng buộc này biến mất.
- **Hai card khi cần kiểm chứng.** Muốn log có `heard`/`rssi` thì cần card thứ hai làm sensor.
  Không có card thứ hai thì dùng `--solo`.
- `wlan1` là card USB rời; rớt bus là chuyện thường. Tool tự dò lại sau khi cắm, nhưng đừng
  hard-code `wlan1`.
- Mô hình được huấn luyện trên testbed WEP của AWID2. Kết quả trên mạng WPA2/WPA3 gia đình
  chưa được thiết lập — repo IDS tự in cảnh báo này mỗi lần chấm.

### Xử lý sự cố

| Triệu chứng | Nguyên nhân | Cách sửa |
|---|---|---|
| `no usable injector` | card phát không lọt frame nào | cắm lại card USB, chạy `sudo iw dev` xem có monitor không |
| `heard 0.0%` suốt | card phát không thật sự inject | thử card khác; MT7921 không inject được |
| `outside the window` lúc calibrate | `--size` sai cho bộ card này | làm theo dòng `Use --size A..B` tool in ra |
| tỉ lệ ~90% | RSSI rơi vào hố | đặt hai card cách nhau 20–40 cm |
| `scan on wlan1 failed` | NetworkManager chưa nhả card | tool tự retry 4 vòng; nếu vẫn lỗi, dùng `--bssid` để bỏ quét |
| tool thoát giữa chừng | card USB rớt | cắm lại, chạy `sudo python3 wifi_impersonation.py --restore` |


## wifi_injection.py

Công cụ phát data frame 802.11 ở **1 Mbps CCK** với hình dạng frame mà bộ phân loại gán nhãn
`injection`.

### Card phát bắt buộc là AR9271

Đây là điểm khác biệt lớn nhất so với hai tool kia. Tool từ chối chạy nếu card phát không phải
`ath9k_htc`:

```
no usable injector (wlan1: rtl8xxxu pins the data rate; needs ath9k_htc)
```

Lý do: `injection` cần frame đi ở 1 Mbps. RTL8188EUS ghim mọi data frame ở 26 Mbps bất kể
radiotap khai gì, `iw dev set bitrates` trả `Operation not supported`. Chạy trên card đó sẽ ra
`normal` 100% — nên tool chặn ngay từ đầu thay vì chạy một phiên vô nghĩa.

AR9271 phát đúng 1 Mbps, đã đo: khai 8 mức rate khác nhau (1 / 2 / 5.5 / 11 / 6 / 12 / 24 / 54),
cả 8 đều lên sóng ở 1 Mbps.

### Chạy

```bash
# Tự dò card, tự lấy kênh từ AP đang kết nối
sudo python3 wifi_injection.py

# Đổi tốc độ
sudo python3 wifi_injection.py --pps 1000

# Trả card về managed mode rồi thoát
sudo python3 wifi_injection.py --restore
```

### Bốn điều kiện

**1. `wlan.fc.ds` phải là 0x01 (to-DS).** Giữ nguyên mọi thứ khác, đổi DS:

| `wlan.fc.ds` | Nhãn |
|---|---|
| 0x00 | `normal` 600/600 |
| **0x01** | **`injection` 600/600** |
| 0x02 | `normal` 600/600 |

**2. Độ dài.** `frame.len` phía thu phải trong **87–99 byte**:

| `frame.len` phía thu | Nhãn |
|---|---|
| ≤ 82 | frame bị coi là malformed, không tới được bộ phân loại |
| **87–99** | **`injection` 100%** (1.910/1.910 qua nhiều lần quét) |
| ≥ 103 | `normal` |

`--size` là độ dài trước khi phát, mặc định 46 cho ra 93 B phía thu. Offset +47 được đo lúc
khởi động bằng 30 frame calibrate, giống hai tool kia.

**3. Kênh phải trùng kênh uplink.** Sensor là monitor VIF trên card đang giữ uplink, mà card
đó bị ghim vào kênh của AP nó đang kết nối. Đặt injector sang kênh khác thì sensor **không
nghe được gì** — đo thực tế: injector kênh 1, sensor kênh 8, phát 200 frame, thu được **0**.

Nên không cần `--ssid`, nhưng cũng không đổi được kênh tấn công bằng `--channel` khi uplink đang
ở kênh khác. Tool chặn ngay từ đầu:

```
--channel 1 does not match the uplink on channel 8. The sensor VIF rides the uplink card and
cannot leave its channel, so it would hear nothing and every run would look like the injector
was dead.
Either drop --channel and let the tool use 8, or move the uplink to channel 1 first.
```

Muốn tấn công kênh khác: chuyển uplink sang kênh đó trước, hoặc cắm card thứ ba làm sensor đặt
được kênh tự do.

**4. addr1 phải là broadcast.** Đây là chỗ dễ sai nhất:

| addr1 | Nhãn |
|---|---|
| `ff:ff:ff:ff:ff:ff` | `injection` 100% |
| unicast (BSSID AP) | `injection` 72% |

Với unicast, card phải ACK và **tự gửi lại** frame khi không thấy ACK. Bản retry đó rời card với
DS=0 và bị chấm `normal`. Tool chọn broadcast nên không có retry.

RSSI **không** phải điều kiện cho nhãn này — điểm số giữ trên ngưỡng suốt dải −100..−10 dBm,
không có hố như `impersonation`.

### Đọc log

```
calibrate injected 46 B, heard 93 B at injmon  (offset +47)
rate      1 Mbps as received
window    87..99 B at the sensor
label     injection  (93 B at 1 Mbps to-DS is inside the window)
pps       600 fps  airtime ~22%

[    2.0s] sent    1201 (  600 fps) | heard    1081 ( 90.0%) | len 93 in window | 1 Mbps | rssi -34.6 dBm (-36..-31)
```

`1 Mbps` là cột quan trọng nhất. Nếu nó hiện số khác, driver đang ghi đè rate và nhãn sẽ sai —
tool dừng ngay ở bước calibrate trong trường hợp đó.

### Kết quả kiểm chứng

| Lần đo | Frame | `injection` | Tỉ lệ |
|---|---|---|---|
| Quét độ dài 87–99 B | 1.910 | 1.910 | 100% |
| Chạy 70 giây, addr1 broadcast | 6.986 | 6.986 | 100% |
| Chạy 43 giây, 600 fps | 7.188 | 7.188 | 100% |
| Chạy 20 giây, 500 fps (hôm nay) | 9.972 | 9.972 | 100% |
| addr1 unicast (để so sánh) | 530 | 383 | 72% |

### Giới hạn

- **Bắt buộc AR9271.** Card khác bị từ chối. Đây không phải hạn chế của tool mà của phần cứng.
- AR9271 là card USB rời, thỉnh thoảng rớt (`ath9k_htc: USB layer deinitialized`). Cắm lại là
  được; tool tự dò lại nên không cần sửa gì.
- Frame phát ra là data frame to-DS tới broadcast với MAC nguồn ngẫu nhiên mỗi frame. Trên sóng
  nó trông như một trạm đang gửi lung tung — đúng bản chất của một cuộc tấn công injection.
- Mô hình huấn luyện trên testbed WEP của AWID2; hiệu lực trên WPA2/WPA3 gia đình chưa được
  thiết lập.

### Xử lý sự cố

| Triệu chứng | Nguyên nhân | Cách sửa |
|---|---|---|
| `no usable injector (... rtl8xxxu ...)` | card phát không phải AR9271 | cắm AR9271 |
| `heard none of the calibration frames` | card phát không lên sóng | cắm lại card, kiểm tra `iw dev` |
| `the card put the frame on air at N Mbps` | driver ghi đè rate | đổi sang AR9271 |
| `--size N puts frames at ... outside the window` | size sai cho bộ card này | làm theo dòng `Use --size A..B` |
| `--channel N does not match the uplink` | sensor không rời được kênh uplink | bỏ `--channel`, hoặc chuyển uplink sang kênh đó trước |
| `no connected wireless interface` (bản cũ) | trước đây cả ba tool đòi một card phải đang kết nối | đã sửa: card rời mạng vẫn dùng được, hoặc thêm `--solo` |
| tool thoát giữa chừng | AR9271 rớt USB | cắm lại, chạy `sudo python3 wifi_injection.py --restore` |

---

## Gửi cho người khác

Chỉ cần **bốn file**:

| File | Kích thước | Bắt buộc |
|---|---|---|
| `wifi_flood.py` | ~24 KB | nếu dùng nhãn `flooding` |
| `wifi_impersonation.py` | ~30 KB | nếu dùng nhãn `impersonation` |
| `wifi_injection.py` | ~22 KB | nếu dùng nhãn `injection` (cần AR9271) |
| `README.md` | ~30 KB | nên gửi kèm |

Gói cả ba tool:

```bash
cd floodtest
zip -j floodtest.zip wifi_flood.py wifi_impersonation.py wifi_injection.py README.md
```

`-j` bỏ đường dẫn thư mục, chỉ gói đúng bốn file.

**Không cần gửi:**

- `*.pcapng` — capture dùng để kiểm chứng, nặng vài chục MB, không liên quan lúc chạy
- `probe_test.py` — script thử nghiệm trong lúc phát triển
- `__pycache__/` — Python tự sinh lại
- `flood-tool.zip` — gói cũ chỉ có `wifi_flood.py`

Người nhận cần tự cài dependency (mục **Cài đặt phần mềm** ở trên) và cần **hai card WiFi**
đúng yêu cầu phần cứng. Tool không tự cài gì, không tải gì từ mạng.

Kiểm tra nhanh sau khi nhận:

```bash
python3 wifi_flood.py --help
python3 wifi_impersonation.py --help
python3 wifi_injection.py --help
```

Chạy được `--help` nghĩa là file nguyên vẹn và Python đọc được. `--help` không cần root và
không đụng vào card.

Bản trong repo IDS: `/home/luaniikvi/Desktop/git/AnToanMangKhongDay/tools/`
— chép `wifi_impersonation.py` vào đó nếu muốn giữ đồng bộ.
