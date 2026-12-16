# Demo Wi-Fi thật: flooding / impersonation / injection

`tools/wifi_attack_demo.py` phát khung IEEE 802.11 thật bằng `scapy` trên card
monitor-mode. Mỗi nhóm kịch bản bám vào cách bộ phân tích AWID của dự án gắn nhãn,
nên kết quả trong **Phân tích tệp** hoặc **Phát lại** đọc được ngay.

Tool không đụng tới AP: không handshake, không giải mã, không đổi cấu hình AP.
Nó chỉ phát khung quảng bá/quản lý giả trên kênh đã chọn.

## Runbook từng bước

Kịch bản demo đầy đủ từ phát khung tới đọc kết quả trong app:
[`tools/RUNBOOK_DEMO.md`](RUNBOOK_DEMO.md).

## Chuẩn bị (một lần)

```bash
sudo apt install -y aircrack-ng tshark python3-scapy
sudo airmon-ng check kill
sudo airmon-ng start wlan1          # tạo wlan1mon
iw dev wlan1mon info | grep -E 'type|channel'
```

Card phải báo `type monitor`. Nếu báo `managed`, airmon chưa bật được cho driver đó.

## Chạy nhanh

```bash
cd /home/kali/Projects/AnToanMangKhongDay
sudo tools/demo_wifi.sh wlan1mon 02:11:22:33:44:55 all --count 150 --rate 80
```

Wrapper này:

1. Đặt `wlan1mon` vào kênh 6 (`CHANNEL=11` để đổi).
2. Bắt `work/demo-wifi.pcap` với filter `wlan host <BSSID>`.
3. Gọi tool với đúng BSSID/kênh.
4. Ctrl+C là dừng cả tshark lẫn tool, in đường dẫn PCAP.

Lưu ý: `--rate 80` với 6 kịch bản × 150 khung là 900 khung (~11 giây). Bắt đầu
nhỏ như vậy rồi nâng dần. `--rate` quá 500 dễ làm driver tự drop và làm hỏng phép đo.

## Chạy từng nhóm

```bash
# Flooding: beacon/probe/auth/assoc/deauth/disassoc, MAC trạm tăng dần
sudo tools/wifi_attack_demo.py flooding --iface wlan1mon --bssid 02:11:22:33:44:55 \
  --count 400 --rate 200

# Impersonation: evil-twin khác kênh, probe-response giả, deauth broadcast, data mạo danh
sudo tools/wifi_attack_demo.py impersonation --iface wlan1mon --bssid 02:11:22:33:44:55 \
  --count 300 --rate 100

# Injection: MAC nguồn multicast, addr3 lệch BSSID, EAPOL-Key sai, sequence lặp
sudo tools/wifi_attack_demo.py injection --iface wlan1mon --bssid 02:11:22:33:44:55 \
  --count 300 --rate 100
```

## Chạy trong lúc app đang Live

App đang ở **Giám sát mạng → Thu trực tiếp (Live)** thì tool phải giữ nguyên kênh,
nếu không `radiotap.channel.freq` lệch và app dừng với `wrong_channel`:

```bash
iw dev wlan0 info | grep channel          # đọc kênh card đang giữ
sudo LIVE=1 CHANNEL=6 tools/demo_wifi.sh wlan0 02:11:22:33:44:55 flooding --count 200 --rate 120
```

`LIVE=1` bỏ `tshark` (app đã tự thu) và truyền `--live-monitor`, cờ này:

- không gọi `iw set channel`, giữ nguyên kênh card;
- bỏ `evil-twin` khỏi danh sách vì nó cố tình đổi kênh;
- gửi 40 beacon thử rồi in `loopback: thu lại N/40` — `0/40` nghĩa là card không
  tự thu khung mình phát, app sẽ không thấy gì, phải dùng card thứ hai.

Gọi trực tiếp cũng được: `sudo python3 tools/wifi_attack_demo.py flooding --iface wlan0
--bssid 02:11:22:33:44:55 --channel 6 --live-monitor --count 200 --rate 120`.

`--dry-run` in hex khung trước khi bắn. `--write-pcap` ghi khung ra tệp để mở
trong tab **Phát lại** mà không cần card:

```bash
python3 tools/wifi_attack_demo.py all --iface wlan1mon --bssid 02:11:22:33:44:55 \
  --count 200 --write-pcap work/demo-generated.pcap
```

Sau đó trong app: **Giám sát → Phát lại (Replay)** chọn `work/demo-generated.pcap`.

## Kịch bản diễn cho hội đồng

| Bước | Lệnh | Kỳ vọng trên app |
|---|---|---|
| 1. Nền sạch | `--write-pcap` chỉ với `probe-flood --count 50` | 50 mẫu `normal`; không cảnh báo |
| 2. Beacon flood | `beacon-flood --count 200 --rate 150` | đa số `flooding`; số BSSID/SSID tăng nhanh trong vài giây |
| 3. Evil twin | `evil-twin --evil-channel 11 --count 120` | `flooding`, kênh khác kênh AP thật, cùng SSID |
| 4. Deauth | `bcast-deauth` hoặc `deauth-flood --count 300` | `normal` ở mô hình AWID — nhấn mạnh: AWID 2 không có lớp deauth, nên bằng chứng phải đọc từ màn hình frame, không từ nhãn AI |
| 5. Injection | `injection --count 300` | `bad-mac`/`eapol-inject` vẫn `normal`; đây là giới hạn nhãn, không phải lỗi tool |

Bảng thực đo bằng `FileAnalyzer` của dự án, mỗi kịch bản 60 khung riêng (840 mẫu
khi gộp): **180 `flooding` / 660 `normal`** — chỉ 3 kịch bản kích được lớp `flooding`.
Model không trả `impersonation` hay `injection` cho bất kỳ khung tổng hợp nào.

| Kịch bản | Nhãn | Kịch bản | Nhãn |
|---|---|---|---|
| beacon-flood | flooding 60 | assoc-flood | flooding 60 |
| evil-twin | flooding 60 | probe-flood | normal 60 |
| auth-flood | normal 60 | deauth-flood | normal 60 |
| disas-flood | normal 60 | probe-spoof | normal 60 |
| bcast-deauth | normal 60 | data-spoof | normal 60 |
| bad-mac | normal 60 | bssid-mismatch | normal 60 |
| eapol-inject | normal 60 | dup-seq | normal 60 |

Đo lại bằng: `--write-pcap` rồi mở tệp trong **Phân tích tệp** hoặc chạy đoạn sau:

```bash
.venv/bin/python -B - <<'PY'
from collections import Counter
from backend.app.core.file_analysis import FileAnalyzer
run = FileAnalyzer().run("work/demo-generated.pcap")
labels = [p.predicted_label for c in run.iter_chunks() if c.inference
          for p in c.inference.predictions]
print(len(labels), Counter(labels))
PY
```

## Vì sao nhiều khung ra `normal`

Mô hình AWID 2 được huấn luyện trên 4 lớp vàng (`normal/flooding/impersonation/injection`),
nhưng đặc trưng là vector thống kê khung, không phải nhãn ngữ nghĩa. Deauth một chiều,
multi-MAC nhỏ, EAPOL sai đều dễ rơi vào `normal` vì đặc trưng gần mẫu quản lý bình thường.
Đây là hành vi thật của model, không phải tool phát sai. Khi demo, đọc thêm màn hình
**Khung / Thiết bị / BSSID** để chỉ ra bằng chứng độc lập với nhãn AI.

## Những chỗ dễ hỏng

- **`Operation not permitted` khi `sendp`**: chưa có `sudo`, hoặc card chưa monitor.
- **`wlan host` không bắt được khung**: `--spread-bssid` làm addr2/addr3 lệch BSSID.
  Bỏ cờ đó, hoặc bắt bằng `-f "wlan"` thay vì `wlan host`.
- **Khung `bad-len` (nhóm `malformed`) làm cả tệp bị từ chối**: đúng như thiết kế —
  `wireless_eligibility` fail-closed khi `_ws.malformed`. Chỉ dùng khi muốn demo
  hành vi từ chối, không chạy chung với nhóm khác.
- **PCAP rỗng**: tshark chưa kịp mở interface. Wrapper đã chờ 0.5 giây; nếu máy chậm,
  tăng lên 1–2 giây.
- **`sudo tools/demo_wifi.sh` báo `Permission denied` khi tạo PCAP**: `dumpcap` bỏ
  quyền root ngay sau khi mở card và không ghi được vào `/home/<user>` (thư mục 700).
  Wrapper hiện chạy `tshark` bằng `sudo -u $SUDO_USER` nên không còn lỗi này. Nếu vẫn
  gặp: kiểm tra bạn gọi bằng `sudo <script>` chứ không phải `sudo -i` rồi chạy trực tiếp.
- **Phiên Live trong app dừng với `wrong_channel`**: app đang thu trên `wlan0` ở 2447 MHz
  (kênh 6) và tool đổi card sang kênh khác, nên `radiotap.channel.freq` không còn khớp
  tần số đã đăng ký. Đây là kiểm tra đúng của app, không phải lỗi. Không thể vừa phát
  vừa thu trên cùng một card: dùng card thứ hai cho sensor, hoặc ghi PCAP rồi phân tích
  ngoại tuyến, hoặc xóa trống ô **Tần số đối chiếu (MHz)** trước khi bấm Bắt đầu.
- **Kênh nhảy**: tool tự gọi `iw dev <iface> set channel <n>` trước mỗi kịch bản khi
  chạy bằng root. Evil-twin chuyển sang `--evil-channel` (mặc định `channel + 5`) để
  tshark trên cùng interface bắt đúng khung. Thêm `--no-follow-channel` nếu card
  không cho đổi kênh (một số driver USB) và đặt kênh thủ công.
