# redteam — active stimulus kit

Hai detector, hai bộ đòn, một menu: `kit.py`.

`NetworkAnalyzer` (rule engine) chỉ chạy ở chế độ TCP/IP. Chế độ Wi-Fi bỏ qua nó —
`multilayer.py` chỉ gọi `stats.add()` rồi đẩy khung sang model AWID 2 qua
`InferenceEngine` và `threat_policy`. Vì vậy frame 802.3 không thể kiểm nhánh Wi-Fi,
và ngược lại. Kit tách đôi cho đúng:

| File | Vai trò |
|---|---|
| `kit.py` | Menu + chạy + chấm điểm cả hai nhánh. Đây là file bạn chạy. |
| `attack.py` | Sinh frame 802.3 cho 13 rule của `network/rules.py`. |
| `verify.py` | Capture + chấm điểm nhánh rule engine. |
| `dot11.py` | Sinh khung 802.11 cho model AWID 2. |
| `verify_wifi.py` | Chấm điểm nhánh Wi-Fi: `CaptureSession` → `InferenceEngine` → `threat_policy`. |

## Yêu cầu

- `python3` với `scapy`, `pandas`, `lightgbm`, `scikit-learn` — dùng `.venv` của project.
- `dumpcap` + `tshark` (Wireshark). `dumpcap` có `cap_net_raw` nên capture không cần root.
- Truyền gói 802.3 cần `CAP_NET_RAW` → chạy `sudo`.
- Truyền khung 802.11 cần card ở monitor mode. Không có card thì dùng `--offline`:
  pcap vẫn đi đúng đường model và vẫn chấm được.

## Chạy

```sh
# menu tương tác (cần sudo để truyền)
sudo python3 redteam/kit.py

# không cần menu
python3 redteam/kit.py --list
sudo python3 redteam/kit.py --attack syn_flood
sudo python3 redteam/kit.py --attack all --deliver real

# chỉ sinh pcap, không truyền gì, không cần root
python3 redteam/kit.py --offline all
python3 redteam/verify.py --replay redteam/captures/volume.pcap --expect IP-03

# nhánh Wi-Fi: sinh pcap 802.11 rồi chấm bằng model AWID 2
python3 redteam/kit.py --wifi all
python3 redteam/dot11.py all --offline /tmp/dot11/x.pcap
python3 redteam/verify_wifi.py /tmp/dot11
```

Trong menu: số `1–13` bắn đòn 802.3, `14–24` chấm stimulus 802.11, `a` bắn cả
bộ 802.3, `w` chấm cả bộ 802.11, `o` ghi pcap 802.3, `p` ghi pcap 802.11, `r`
replay pcap có sẵn, `d` đổi shadow/real, `q` thoát.

`--deliver real` nhắm MAC gateway thật: SYN đi tới router, RST/ICMP nhận phản hồi.
Mặc định `shadow` gửi tới MAC không tồn tại (`02:00:00:00:00:fe`) nên frame vẫn
được capture ở đầu ra nhưng không thiết bị nào trả lời — rule vẫn khớp vì detector
chỉ đọc chiều đi.

## Bản đồ đòn → rule

| Đòn | Rule | Chữ ký |
|---|---|---|
| `arp_poison` | ARP-01 (+ARP-03) | cùng IP gateway công bố dưới 2 MAC xen kẽ |
| `arp_replies` | ARP-02 | 40 reply không có request, MAC nguồn ≠ eth.src |
| `gratuitous` | ARP-03 | 16 gratuitous ARP cùng IP, một MAC |
| `syn_flood` | TCP-01 | 150 SYN cổng nguồn khác nhau, không hoàn tất |
| `port_scan` | TCP-02 | SYN tới 40 cổng đích của một host |
| `rst_flood` | TCP-03 | 60 RST từ một nguồn |
| `icmp_flood` | IP-01 | 320 echo request cùng đích |
| `udp_flood` | IP-02 | 1050 UDP cùng IP:port đích |
| `dns_flood` | DNS-03 | 210 truy vấn tới một resolver |
| `dns_tunnel` | DNS-02 | 40 nhãn 40 ký tự ngẫu nhiên, cùng hậu tố |
| `dns_spoof` | DNS-01 | 10 response không ghép được truy vấn |
| `volume` | IP-03 | 2 cửa sổ baseline rồi burst > 10 MB |
| `proto_shift` | IP-04 | 2 cửa sổ TCP baseline rồi cửa sổ UDP ≥ 75% |

## Bản đồ stimulus 802.11 → model

Không có rule ID ở đây. Model trả một trong bốn class `normal / flooding /
impersonation / injection`, rồi `threat_policy` chỉ nâng thành alert khi
`score ≥ 0.80`, `coverage ≥ 0.20` và đủ 3 mẫu trong cửa sổ 10 s.

| Stimulus | Kỳ vọng | Chữ ký |
|---|---|---|
| `assoc` | flooding, alert | 200 association request cùng BSSID |
| `reassoc` | flooding, alert | 200 reassociation request (subtype 2) |
| `beacon` | flooding, alert | 200 beacon ESS/SSID `TESTLAB` |
| `probe_response` | flooding, alert | 200 probe response cùng BSSID |
| `deauth` | flooding, alert | 200 deauth reason 1 tới một station |
| `disassoc` | flooding, alert | 200 disassociation reason 1 |
| `broadcast_deauth` | flooding, alert | như `deauth`, đích `ff:ff:ff:ff:ff:ff` |
| `beacon_spoof` | flooding, alert | 200 beacon, BSSID xoay vòng, cùng SSID |
| `assoc_rotating` | flooding, alert | 200 assoc request từ station xoay vòng |
| `auth_request` | normal, không alert | 200 authentication request — đối chứng âm |
| `assoc_response` | flooding **dưới sàn điểm**, không alert | 200 association response, score 0.765 |

Hai tham số quyết định model có gọi `flooding` hay không, cả hai đều đo trên
model hiện tại với chính extractor của project:

- `radiotap.datarate` (`feat_46`) phải là **1 Mbps**. Từ 2 Mbps trở lên điểm tụt
  dưới sàn 0.80.
- `wlan.frag` (`feat_80`) phải bằng **0**. Sequence-control là 12 bit số thứ tự
  + 4 bit mảnh, nên phải ghi `SC = i << 4`; ghi `SC = i` sẽ bật bit mảnh ở phần
  lớn frame và model trả `normal`.

Data frame, control frame, và authentication/association response không kích
được model ở mọi tốc độ. Đó là lý do `auth_request` và `assoc_response` tồn tại:
một kết quả sạch ở hai ca này chứng minh đường ống không bắn bừa, và sàn điểm
thật sự có tác dụng.

## Ghi chú vận hành

- `volume` gửi ~11.400 frame 1 kB trong ~10 s: khoảng 11 MB lên dây. Trên Wi-Fi
  dùng chung, đó là băng thông thật của bạn.
- `arp_poison` tạm thời làm sai bảng ARP của máy bạn; `attack.py` tự phát lại MAC
  gateway thật sau 3 s, và router cũng tự ARP lại. Nếu mất mạng, `arp -d <gateway>`
  hoặc rút/cắm lại.
- Mỗi đòn tự canh thời gian trong một cửa sổ 10 s để khớp `window` mặc định. Nếu
  bạn đổi `window` trong `/api/network/config`, đổi `WIDTH` trong `attack.py`.
- Detector gộp sự kiện theo `cooldown` 30 s cho cùng rule+interface+đối tượng;
  chạy `all` sẽ thấy đúng một event mỗi rule.
- `dot11.py` từ chối truyền nếu interface không phải 802.11 (`/sys/class/net/<if>/type`
  phải là 801 hoặc 803). Đẩy frame Radiotap qua `eth0` sẽ chỉ đưa rác lên dây.
  Trên máy chỉ có `eth0`, dùng `--offline`: pcap vẫn đi đúng `CaptureSession(mode="wireless")`.
- `--wifi all` chấm 11 stimulus trong khoảng 20 s. Mỗi pcap nằm ở
  `redteam/captures/dot11/`.
