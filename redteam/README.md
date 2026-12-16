# redteam — active stimulus kit

Một menu duy nhất: `kit.py`. Chọn đòn, nó bắn và tự chấm bằng chính
`NetworkAnalyzer` của project. Mỗi đòn viết đúng chữ ký mà
`backend/app/core/network/rules.py` khớp, nên PASS nghĩa là detector nhận đúng
loại tấn công đó.

| File | Vai trò |
|---|---|
| `kit.py` | Menu + chạy + chấm điểm. Đây là file bạn chạy. |
| `attack.py` | Thư viện sinh frame cho từng đòn (cũng chạy trực tiếp được). |
| `verify.py` | Capture + replay + chấm điểm (kit gọi vào). |

## Yêu cầu

- `python3` với `scapy` (`pip install scapy`)
- `dumpcap` + `tshark` (Wireshark). `dumpcap` có `cap_net_raw` nên capture không cần root.
- Truyền gói cần `CAP_NET_RAW` → chạy `sudo`. Chỉ `verify.py` cần `sudo`.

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
```

Trong menu: số `1–13` bắn một đòn, `a` bắn tất cả, `o` chỉ ghi pcap, `r` replay
pcap có sẵn, `d` đổi shadow/real, `q` thoát.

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
