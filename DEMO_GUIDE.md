# Trình diễn và đối chứng ngoại tuyến

## Bảo vệ đồ án trong khoảng bốn phút

Dùng kho demo riêng theo [hướng dẫn chạy](HUONG_DAN_CHAY.md). Chuẩn bị một tệp đã được phép hoặc một phiên còn chi tiết. Nếu thiếu dữ liệu ở một bước, nói rõ giới hạn rồi bỏ qua. Có thể trình bày toàn bộ phần ngoại tuyến mà không thu trực tiếp.

1. **0:00–0:30 · Tổng quan.** Nêu phạm vi các phiên hoàn tất còn lưu. Phân biệt số mẫu đã đọc, số dự đoán bị đánh dấu và cảnh báo cần xem. Một cảnh báo có thể gộp nhiều mẫu. Nếu kho trống, chuyển ngay sang chọn tệp.
2. **0:30–1:10 · Phân tích tệp.** Chọn **Phân tích tệp mới** và tệp CSV phù hợp hoặc PCAP/PCAPNG đã được phép. Chỉ ra định dạng và nhánh phân tích. Mở **Chi tiết kiểm tra và lưu ý** hoặc **Bảng đặc trưng** khi cần đối chiếu. Bấm **Bắt đầu phân tích**. Nếu chỉ có phiên cũ, dùng **Lịch sử dự đoán → Xem theo phiên** và nói rằng không thể kiểm tra lại nguồn đã mất.
3. **1:10–2:15 · Đọc một mẫu.** Nêu mã phiên, nguồn, số dòng đã phân loại và số dòng thiếu dữ liệu. Nếu có nhãn, chọn một ô khác 0 trong **Sai số AI** để xem đúng các dòng liên quan. Chọn một dòng có dữ liệu rồi bấm **Giải thích dự đoán** cạnh bảng. Đọc số trường quan sát được và điểm từng lớp. Thanh hai chiều cho thấy đóng góp tăng hoặc giảm điểm thô. Điểm chưa hiệu chỉnh không cho biết xác suất bị xâm nhập. Thiếu nhãn thì nói “Chưa có nhãn gốc để kiểm chứng”.
4. **2:15–2:50 · Truy lại bằng chứng.** Nhấn Esc. Nếu có dự đoán bất thường, vào **Tổng quan → AI đánh dấu**, mở một dòng còn lưu rồi trở về bằng Esc. So với **Cảnh báo cần xem**, nêu quy tắc gộp và tình trạng bằng chứng. Không tạo sự kiện để minh họa. Nếu chỉ có TCP/IP, thay phần XAI bằng **Lưu lượng mạng**, chọn đúng mã phiên và mở **Gói tin** hoặc **DNS**. Mở **Biểu đồ và thống kê** khi cần so sánh theo thời gian.
5. **2:50–3:25 · Mô hình AI.** Chỉ ra 67 đầu vào, bốn lớp và phiên bản. Tách hình huấn luyện, đánh giá AWID Test nếu có và đánh giá trên tệp người dùng. Chưa có dữ liệu độc lập thì ghi “Chờ dữ liệu độc lập”. Mô hình TCP/IP có trạng thái riêng.
6. **3:25–4:15 · Báo cáo.** Mở lại mẫu đã chọn và bấm **Đưa mẫu vào báo cáo** nếu còn TreeSHAP. Hoặc vào **Báo cáo** và chọn đúng mã phiên. Kiểm tra nguồn, thời gian, phạm vi lưu, ví dụ được chọn và tùy chọn ẩn định danh. Chọn **Tóm tắt AI** hoặc **Tóm tắt mạng**, chọn PDF rồi **Tạo báo cáo**. Chọn dòng vừa tạo, **Lưu tệp về máy** với tên mới, mở trang đầu và đối chiếu mã phiên. Nếu thiếu phông PDF, dùng CSV báo cáo.

## Phụ lục kiểm thử riêng

Các bước dưới đây dùng một bộ fixture kiểm thử và một phiên riêng. Không trộn kết quả fixture vào báo cáo vận hành, số liệu đánh giá mô hình hoặc kết luận về mạng thật. Không cần quyền thu trực tiếp để đọc tệp.

## Kịch bản ngắn trước giảng viên

1. **Ngoại tuyến có nhãn**. Dùng tệp AWID được cấp phép có `class`. Xem số cột, số mẫu kiểm tra, tình trạng nhãn và trường thiếu trước khi chạy. Sau khi chạy, đối chiếu một dự đoán sai nếu có, phép chia số đúng cho số được đánh giá và ma trận nhầm lẫn. Nếu thiếu tệp có nhãn, trình bày giới hạn này và dùng phần 6 để kiểm tra dữ liệu không nhãn.
2. **Replay**. Chọn bản ghi có sẵn ở mục giám sát và xem các gói xuất hiện theo thời gian nguồn. Không phát gói lên mạng.
3. **Live**. Chỉ minh họa trên thiết bị được phép. Theo dõi dự đoán ngay trong phiên, dừng và kiểm tra lịch sử chỉ có phiên Live tương ứng. Nút lưu bản ghi là tùy chọn. Không cần mở lại tệp để nhận dự đoán.
4. **Kiểm tra từ chối**. Chọn CSV báo cáo hoặc bảng tóm tắt bảy cột của Wireshark. Đọc lý do nút bắt đầu bị khóa. Chọn lại CSV dữ liệu phân tích để chứng minh giao diện khôi phục.

## 1. Chuẩn bị

Cài môi trường theo [HUONG_DAN_CHAY.md](HUONG_DAN_CHAY.md), kích hoạt môi trường ảo và mở terminal tại gốc dự án. Chạy lệnh sau để tạo bốn tệp thử nghiệm riêng trong `work/`. Mỗi lần chạy tạo thư mục mới và in ra đường dẫn. Không sử dụng khóa hoặc dữ liệu cá nhân.

```sh
python -c "from pathlib import Path; from tempfile import mkdtemp; from tests.network_fixtures import ethernet, wifi, radiotap, mixed; Path('work').mkdir(exist_ok=True); d=Path(mkdtemp(dir='work',prefix='offline-test-')); print(d.resolve()); [(d/name).write_bytes(make()) for name,make in [('ethernet.pcap',ethernet),('wifi.pcap',wifi),('radiotap.pcap',radiotap),('mixed.pcapng',mixed)]]"
tshark -v
python -m unittest tests.test_network_core tests.test_network_parity tests.test_wifi_audit -v
```

Trên desktop, mở **Phân tích tệp** (trên web là **Phân tích file**), chọn các tệp vừa tạo và giữ **Tự nhận diện**. Mở bảng 67 đặc trưng. Chỉ ra rằng Ethernet không đi vào AWID và khung 802.11 thuần thiếu Radiotap. Lúc này **Lịch sử** chưa thêm phiên nào. Bấm **Bắt đầu phân tích**. Theo dõi từng phiên đến khi hoàn tất. Thêm tiền tố “Kiểm thử” vào tên phiên để nhận diện khi dọn dẹp.

## 2. Từ gói đến luồng và DNS

Trong **Lưu lượng mạng**, chọn phiên `ethernet.pcap`. Mở cùng tệp trong Wireshark. Tắt phân giải tên để nhìn thấy địa chỉ số. Đối chiếu từng hàng sau.

| Hạng mục | Thao tác Wireshark | Kết quả của fixture Ethernet |
|---|---|---|
| Kích thước và thời gian | Statistics → Capture File Properties, bỏ mọi bộ lọc | 7 gói, 464 byte theo `frame.len`, khoảng đo 0,6 giây. Gói đầu có epoch 1700000000. |
| TCP | Lọc `tcp`, mở cờ trong TCP | Gói 1–3 lần lượt SYN, SYN-ACK, ACK. Máy đầu 192.0.2.10 cổng 49152, đầu kia 198.51.100.53 cổng 443. |
| UDP và DNS | Lọc `udp` rồi `dns.flags.response == 0` và `dns.flags.response == 1` | 3 UDP, trong đó 1 truy vấn và 1 phản hồi DNS. Gói 4–5 là example.org, A, ID 0x0209, cổng 53001 và 53. Độ trễ xấp xỉ 100 ms, IP trả về 198.51.100.53, TTL 300 giây. |
| IPv6 | Lọc `ipv6` | Gói 6 từ 2001:db8::10 cổng 41234 đến 2001:db8::53 cổng 41235. |
| ARP | Lọc `arp`, xem Sender MAC Address và Sender IP Address | Gói 7 công bố 198.51.100.53 cùng MAC 02:00:00:00:00:53. Một phản hồi đơn lẻ không đủ kết luận giả mạo. |
| Luồng | Statistics → Conversations, thẻ TCP và UDP | 1 luồng TCP 180 byte. 2 luồng UDP lần lượt 158 và 66 byte. ARP không tạo luồng IP. |
| Phân bố | Statistics → Protocol Hierarchy | Theo lớp có 5 IPv4, 1 IPv6, 3 TCP, 3 UDP, 2 DNS và 1 ARP. Theo giao thức chính có 3 TCP, 2 DNS, 1 UDP và 1 ARP. |

Chọn một hàng trong **Luồng**, mở **Chi tiết**, rồi xem **Gói tin** theo mã luồng. Chọn IP để đối chiếu các gói theo cả hai hướng. Chuyển sang **DNS** và lọc lần lượt truy vấn và phản hồi. Kiểm tra `query_frame` trong chi tiết phản hồi. Mở bảng thiết bị và liên kết để xác nhận IP và MAC quan sát được. Không suy ra vị trí vật lý hoặc quyền sở hữu từ liên kết này.

Có thể dùng TShark tại thư mục vừa tạo để kiểm tra độc lập.

```sh
tshark -n -r ethernet.pcap -T fields -e frame.number -e frame.time_epoch -e frame.len -e frame.protocols -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e tcp.srcport -e tcp.dstport -e tcp.flags -e udp.srcport -e udp.dstport
tshark -n -r ethernet.pcap -Y dns -T fields -e frame.number -e dns.id -e dns.qry.name -e dns.flags.response -e dns.flags.rcode -e dns.a -e dns.resp.ttl
tshark -n -r ethernet.pcap -Y arp -T fields -e arp.src.hw_mac -e arp.src.proto_ipv4
tshark -n -q -r ethernet.pcap -z conv,tcp -z conv,udp -z io,stat,0
```

Khi dùng capture khác, ghi lại filter, phiên bản TShark, số interface và cửa sổ thời gian. Số Conversation của Wireshark có thể khác nếu ứng dụng tách luồng theo thời gian chờ, VLAN, interface, tái sử dụng cổng hoặc giới hạn RAM. So sánh tổng phiên trước khi đối chiếu bảng chi tiết đã giới hạn lưu. Tốc độ trung bình tính theo thời gian gói gốc, không theo tốc độ phát lại.

## 3. Wi-Fi, Radiotap và kết hợp

- Mở `wifi.pcap` rồi lọc `wlan.fc.type_subtype == 8` trong Wireshark. Kiểm tra SSID Sentinel-Test, BSSID 02:00:00:00:00:53, RSN, AKM PSK, CCMP-128 và PMF tùy chọn. Beacon hợp lệ không cần IP. Kiểm tra số mẫu Wi-Fi và trạng thái dự đoán thật của mô hình.
- Mở `radiotap.pcap`. So sánh `radiotap.dbm_antsignal` bằng −55 dBm và `radiotap.channel.freq` bằng 2437 MHz. Tệp Wi-Fi trước đó không chứa các phép đo Radiotap này.
- Mở `mixed.pcapng` và lọc `frame.interface_id == 0` rồi `frame.interface_id == 1`. Giao diện thứ nhất có bảy khung Ethernet, giao diện thứ hai có một Beacon. Chế độ kết hợp phải giữ đúng một mẫu đủ điều kiện cho AWID. Chọn lại **Chỉ phân tích mạng** để kiểm tra việc bỏ qua AWID. Chọn **Chỉ Wi-Fi** trên tệp Ethernet để kiểm tra thông báo không tương thích.
- Trên Linux, từ gốc dự án, chạy `python -m unittest tests.test_session_key -v` để kiểm chứng riêng trường hợp có và không có TK phù hợp. Bộ thử mã hóa fixture cục bộ bằng khóa ngẫu nhiên trong bộ nhớ, cần thư viện `cryptography` ở môi trường thử hoặc Python hệ thống. Các phép thử đối chiếu đặc trưng AWID, phạm vi thiết bị, khả năng nhận diện DNS và giới hạn với TLS. Không yêu cầu nhập thông tin xác thực thật. Xem [phạm vi đọc bổ sung](NETWORK_ANALYSIS.md#đọc-bổ-sung-với-khóa-phiên-được-cấp-phép).

## 4. Kiểm tra quy tắc và mô hình

Bộ fixture Ethernet cơ bản dùng để kiểm tra đo lường. Khi không phát hiện dấu hiệu, để nguyên trạng thái trống. Muốn kiểm tra điều kiện cảnh báo, chạy từ gốc dự án.

```sh
python -m unittest tests.test_network_core.RuleTests tests.test_network_core.DNSTests -v
python -m unittest tests.test_network_ai -v
```

Các ca kiểm tra dùng quan sát ngoại tuyến cho xung đột ARP, thay đổi gateway, bắt tay TCP đủ và thiếu, truy vấn DNS trùng ID, phản hồi mâu thuẫn, nhãn bất thường và trường hợp CDN hợp lệ. Đọc [DETECTION_RULES.md](DETECTION_RULES.md) để đối chiếu các điều kiện. Nếu có capture được phép chứa dấu hiệu, mở **Cảnh báo**, lọc nhóm, nguồn và thời gian. Đối chiếu mã gói, ngưỡng, lý do có thể nhầm và đề xuất. Mở nhóm sự kiện nếu có nhiều dấu hiệu liên quan. Không dựng tấn công để tạo cảnh báo.

Ở trang mô hình, phân biệt 67 đặc trưng AWID với lược đồ luồng mạng. Nếu Network AI chưa sẵn sàng, bảng dự đoán mạng phải trống. Khi có mô hình hợp lệ, mở dự đoán luồng đã đóng, đối chiếu phiên bản và đóng góp đặc trưng theo [AI_MODEL_GUIDE.md](AI_MODEL_GUIDE.md). Với CSV AWID có nhãn gốc, chỉ so sánh trên các hàng được dự đoán. Điểm trên CSV tự chọn không đại diện cho một tập đánh giá độc lập.

## 5. Phát lại, lưu kết quả và dọn dẹp

1. Tại **Replay**, nhập tệp thử nghiệm tương thích và chạy phát lại. Kiểm tra số gói đã xử lý và thời gian nguồn. Replay đọc bản ghi, không phát lại gói lên mạng.
2. Với **Live**, chỉ thao tác khi có thiết bị và giấy phép phù hợp. Chọn Managed hoặc Ethernet cho TCP/IP. Khi cần raw 802.11, kiểm tra khả năng adapter, driver và link type. Dừng phiên rồi xem kết quả. Nếu chưa thực hiện trên thiết bị thật, ghi rõ giới hạn này khi trình bày.
3. Mở **Lịch sử dự đoán → Xem theo phiên**, đổi tên một phiên thử. Tạo PDF, CSV và Excel cho phiên. Đối chiếu tổng số gói, DNS, luồng, giới hạn lưu và các bảng tương ứng. Với CSV đặc trưng AWID, ứng dụng tự nhận diện bố cục khi nhập lại.
4. Chọn riêng các phiên thử nghiệm vừa tạo rồi xóa. Kiểm tra báo cáo và dữ liệu phụ thuộc đã biến mất, bốn tệp gốc trong `work/` vẫn còn. Quản lý bản ghi Replay riêng nếu đã nhập. Không chọn xóa toàn bộ trên kho có phiên vận hành.

## 6. Kiểm chứng CSV khép kín trước khi bảo vệ

1. Tách dữ liệu demo bằng `--runtime-dir work/demo-runtime`. Mở **Phân tích tệp** với `radiotap.pcap` hoặc capture Wi-Fi được phép. Ghi số mẫu Wi-Fi, số mẫu đủ dữ liệu, nhãn, trạng thái và điểm từng lớp. Kiểm tra ngưỡng đang dùng trong **Cài đặt**.
2. Ở **Báo cáo**, chọn đúng phiên, chọn **CSV dữ liệu phân tích**, tạo rồi tải tệp có `AWID67` trong tên. Không mở và lưu lại qua phần mềm bảng tính.
3. Kéo tệp nguyên trạng vào **Phân tích tệp**, kiểm tra **67/67** cột ánh xạ rồi bấm **Bắt đầu phân tích**. Kiểm tra số hàng, 67 tên cột kỹ thuật, số đặc trưng hiện diện, phân bố lớp, nhãn và điểm. Một hàng tiêu đề không được tính là mẫu.
4. Lặp lại với `mixed.pcapng`. Trong 8 gói chỉ một khung thuộc nhánh Wi-Fi. Tệp tái nhập có một hàng dữ liệu. Dùng PCAPNG gốc để xem lại DNS và luồng.
5. Kiểm tra âm bằng **CSV báo cáo**. Định dạng này có tiêu đề trình bày và bị từ chối khi nhập làm dữ liệu AI. Phiên chỉ có Ethernet không có vector AWID để xuất.
6. Chạy các phép kiểm tra dưới đây để so sánh đến từng giá trị float32, kể cả vị trí thiếu, và cả bốn điểm lớp. Các kiểm thử tự tạo kho riêng và dọn sau khi chạy.

```sh
python -B -m unittest tests.test_csv_roundtrip tests.test_network_reports -v
python -B -m unittest tests.test_ui_roundtrip -v
```

Tệp 67 đặc trưng không mang nhãn gốc hoặc dấu thời gian nguồn. Vì vậy không dùng CSV tái nhập để báo cáo độ chính xác trên nhãn, dựng lại cửa sổ thời gian cảnh báo hay xác nhận tính tương đương với một cặp PCAP/CSV độc lập của nhà phát hành AWID.
