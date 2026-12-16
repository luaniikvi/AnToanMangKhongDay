# Phân tích mạng và luồng kết nối

## Phạm vi đo

Một phiên giữ nguyên thứ tự khung nguồn. TShark được gọi với `-n` để tránh phân giải tên ngoài ý muốn. Danh sách trường ở [network_fields.py](backend/app/core/network_fields.py) được đối chiếu với `tshark -G fields`. Thiếu một trường tùy chọn chỉ làm mất phép đo liên quan. Kiểm tra chặt kiểu dữ liệu và phiên bản của nhánh AWID 2 vẫn áp dụng trước khi suy luận.

| Chế độ | Khi nào dùng | Kết quả có thể quan sát |
|---|---|---|
| Tự nhận diện | PCAP, PCAPNG, kể cả nhiều interface | Kết hợp khi có cả khung Wi-Fi hợp lệ và dữ liệu mạng đọc được. |
| Chỉ phân tích mạng | Ethernet, Wi-Fi Managed, máy ảo hoặc bản ghi có IP | Gói, luồng, DNS, ARP và cảnh báo mạng. Không gửi gói IP tới AWID. |
| Chỉ Wi-Fi | Khung IEEE 802.11 hoặc Radiotap tương thích | Phân tích khung gốc bằng 75 đặc trưng AWID. Management và Control có thể không có IP. |

`frame.number` là số gói trong nguồn. `time_epoch` giữ chuỗi thời gian gốc để đối chiếu với Wireshark. `timestamp` tính bằng giây kể từ Unix epoch và được dùng cho phép tính. `length` lấy từ `frame.len`, còn `capture_length` từ `frame.cap_len`. Khi gói bị cắt, thống kê byte vẫn dựa vào độ dài gốc được ghi trong capture. Trường thiếu để trống. Khung được TShark đánh dấu lỗi vẫn góp vào số đếm mạng và `malformed` nhưng bị loại khỏi bộ gom luồng và quy tắc.

`stack` mô tả các lớp TShark nhận diện. Bản ghi dùng lớp IP và giao vận ngoài cùng, tránh gán cổng TCP được trích dẫn trong ICMP Error cho gói ICMP. Với nhiều VLAN, bộ gom sử dụng VLAN ngoài cùng. Thông tin TCP gồm số thứ tự, ACK, cờ, cửa sổ, độ dài đoạn, stream và thời gian ACK nếu có. Truyền lại, ACK lặp, sai thứ tự và cửa sổ bằng 0 là chỉ báo của TShark. Mất gói tại điểm thu cũng có thể tạo ra các chỉ báo này. UDP có cổng, chiều dài và stream khi được hỗ trợ.

`details` chỉ chứa dữ liệu đã chọn như loại ICMP, DHCP, phiên bản QUIC, mã HTTP, loại bắt tay TLS hay chế độ NTP. SSH và SSDP có thể xuất hiện trong ngăn xếp khi bộ phân tích nhận diện. Không thu nội dung HTTP, cookie, URI, mật khẩu, dữ liệu ứng dụng hoặc bản rõ TLS. Xem [phân tích DNS](DNS_ANALYSIS.md) để hiểu các trường hợp chỉ có dữ liệu mã hóa.

## Đọc thống kê

- `protocols` gán mỗi gói vào một giao thức chính. Tổng theo giao thức bằng số gói. Ví dụ UDP mang DNS được tính một lần ở nhóm DNS.
- `layers` đếm một lần mỗi lớp xuất hiện trong từng gói. Ví dụ trên cũng đóng góp cho UDP và IP. Chia một số đếm cho tổng số gói để lấy tỷ lệ của lớp đó. Tổng tỷ lệ có thể vượt 100%.
- `layer_bytes` cộng độ dài toàn khung cho từng lớp xuất hiện. Đây là dung lượng khung mang giao thức, không đo số byte dành riêng cho tiêu đề hoặc dữ liệu của giao thức.
- Tốc độ trung bình bằng số gói, số byte hoặc số bit chia cho khoảng cách giữa thời điểm nhỏ nhất và lớn nhất. Nếu thiếu thời gian hoặc khoảng đo bằng 0, tốc độ để trống. Trục thời gian bắt đầu với các khoảng 1 giây, gộp từng cặp khi vượt 120 khoảng có dữ liệu. `bin_seconds` cho biết độ rộng thực tế. Không nội suy các khoảng thiếu gói.
- IP nguồn và đích xếp theo số byte của khung có IP. MAC tính số byte tham gia ở mỗi đầu, kể cả multicast hoặc broadcast. Số MAC không đồng nghĩa với số thiết bị vật lý. Cổng đích xếp theo số gói, tách TCP và UDP.
- `local_networks` nhận các CIDR của vùng đang giám sát. Khi cả hai đầu trong vùng, gói thuộc `internal`. Khi chỉ nguồn hoặc chỉ đích trong vùng, hướng là `outbound` hoặc `inbound`. Cả hai ngoài vùng là `external`. Chưa cấu hình hoặc thiếu IP thì hướng là `unknown`. Không mặc định mọi địa chỉ riêng đều thuộc cùng mạng.

## Luồng hai chiều

[FlowTable](backend/app/core/network/flows.py) nhóm theo giao thức và hai cặp IP–cổng, tách phiên, section, interface và VLAN. ICMP/ICMPv6 không có cổng nên chỉ nhóm theo cặp IP và giao thức. Luồng bắt đầu theo chiều gói đầu tiên nhìn thấy. Hai đầu có thể đổi vai trò nếu capture bắt đầu giữa kết nối. Số `tcp.stream` hoặc `udp.stream` của TShark chỉ là thông tin bổ sung vì chúng có thể bắt đầu lại khi chuyển lô.

Luồng được xuất khi kết thúc phiên, hết thời gian không hoạt động, nhận RST, tái sử dụng cùng bộ địa chỉ cho kết nối TCP mới hoặc khi buộc phải giải phóng chỗ. `end_reason` cho biết lý do. FIN một chiều và hai chiều lần lượt cho trạng thái `half_closed` và `closed`. Bảng có thể giữ luồng đã thấy FIN đến khi hết hạn để ghi nhận ACK cuối. `active_flows` đếm luồng còn giữ trong bộ nhớ. Chỉ các luồng đã xuất mới đi vào suy luận AI mạng.

| Trường | Cách tính |
|---|---|
| `duration` | Thời điểm lớn nhất trừ nhỏ nhất, đơn vị giây. |
| `fwd_packets`, `bwd_packets`, `fwd_bytes`, `bwd_bytes` | Số gói và byte theo chiều đầu tiên quan sát và chiều ngược lại. |
| `length_*`, `iat_*` | Min, max, trung bình và độ lệch chuẩn tổng thể cập nhật từng gói. IAT là khoảng cách thời gian giữa các gói, tính bằng giây. Bỏ khoảng âm và tăng `out_of_order_timestamps`. |
| `active_time`, `idle_time` | Khoảng cách trên 1 giây được cộng vào thời gian nghỉ. Thời gian hoạt động là phần còn lại của thời lượng. |
| `flags`, `syn_ack_ratio` | Mỗi cờ tăng bộ đếm riêng. Tỷ số bằng tổng số gói có SYN chia cho tổng số gói có ACK. SYN-ACK đóng góp cho cả hai. |
| `upload_download_ratio` | Byte theo chiều đầu tiên chia byte chiều ngược. Tên trường chỉ quy ước chiều, không khẳng định thiết bị nào là máy khách. |
| `handshake_completed` | Đúng khi quan sát SYN, SYN-ACK, ACK đúng chiều và phù hợp số thứ tự khi có. Sai khi thấy SYN rồi RST trước hoàn tất. Còn lại để trống. |

Các tỷ số có mẫu số bằng 0 để trống. TCP handshake hoàn thành không xác nhận đăng nhập, HTTP thành công hay tính toàn vẹn của dữ liệu ứng dụng.

## Phạm vi lưu và truy vấn

Mặc định `max_flows=8192` và `flow_timeout=120` giây. Khi đầy, luồng ít được cập nhật nhất được xuất với lý do `capacity`. `evicted_flows` tăng khi trường hợp này xảy ra. Bộ đếm địa chỉ và cổng giữ tối đa 16.384 khóa mỗi nhóm, giữ lại số đếm của khóa đã nhận. `cardinality_limited` báo danh sách có thể thiếu. Số đếm tổng tiếp tục cập nhật sau khi đạt giới hạn lưu chi tiết.

`GET /api/jobs/{id}/network` trả về chế độ, trạng thái, số liệu tổng và mức lưu thực tế. Thêm `/packets`, `/flows`, `/dns`, `/arp`, `/events`, `/incidents`, `/predictions`, `/devices` hoặc `/links` để tra cứu. Ví dụ `/network/flows?sort=bytes&desc=true&limit=25&offset=0` lấy 25 luồng lớn nhất đã lưu. Dùng `flow_id` hoặc `ip` để chuyển qua các bảng cùng phiên. Tra cứu không thay đổi tổng số liệu phiên. Bảng liên kết chỉ ghi các đầu mút thực sự xuất hiện trong cùng khung. Một địa chỉ MAC của router có thể chuyển lưu lượng của nhiều IP.

## Cấu hình bảo mật 802.11 quan sát được

[WirelessAudit](backend/app/core/wifi_audit.py) đọc Beacon và Probe Response đầy đủ, lưu quảng bá gần nhất của tối đa 32 BSSID. SSID ẩn hoặc không giải mã được để trống. `limited` báo khi vượt giới hạn. Các bộ mã hóa pairwise và group, phương thức quản lý khóa AKM và khả năng bảo vệ khung quản lý PMF phản ánh nội dung quảng bá. Giao thức thực tế mà một thiết bị thương lượng có thể khác.

- Privacy tắt và không có RSN/WPA cho kết quả Open. Nếu chỉ thấy Privacy bật, kết quả `WEP?` yêu cầu kiểm tra thêm. Cần thấy trường WEP IV cùng BSSID để tăng mức bằng chứng. Ứng dụng không lưu giá trị IV trong bảng kiểm tra bảo mật.
- WPA được nhận diện từ phần tử WPA. RSN có PSK cho dấu hiệu WPA2, SAE cho WPA3, cả hai cho chế độ chuyển tiếp. OWE được ghi riêng. Với 802.1X chung, kết quả giữ nhãn RSN Enterprise nếu chưa phân biệt được thế hệ.
- PMF có thể bắt buộc, tùy chọn, tắt, không rõ hoặc có hai bit trái ngược nhau. Đối chiếu theo [trường WLAN của Wireshark](https://www.wireshark.org/docs/dfref/w/wlan.html) và [hướng dẫn triển khai WPA3 của Cisco](https://www.cisco.com/c/en/us/td/docs/wireless/controller/9800/technical-reference/wpa3-dg.pdf).

### Đọc bổ sung với khóa phiên được cấp phép

Tùy chọn này áp dụng cho một capture Wi-Fi ngoại tuyến ở chế độ tự nhận diện trên Linux có `memfd` và `/proc`. Chỉ dùng khi được phép với cặp BSSID và thiết bị đã xác định. Ứng dụng chỉ nhận TK 16 hoặc 32 byte do người quản trị buổi thử nghiệm cung cấp, biểu diễn bằng 32 hoặc 64 ký tự hex theo [hướng dẫn Wireshark](https://www.wireshark.org/docs/wsug_html_chunked/Ch80211Keys.html). Không nhập mật khẩu mạng, khóa TLS hay khóa của thiết bị khác.

Mã chờ dùng một lần có hạn 120 giây, tối đa 8 mã. Bản sao có thể sửa trong bộ nhớ được xóa khi kết thúc. TShark nhận cấu hình qua bộ mô tả tệp bộ nhớ được kế thừa. Thư mục cá nhân tạm có quyền 0700 và chỉ chứa liên kết tới `memfd` cùng bản sao các khung còn mã hóa thuộc đúng cặp địa chỉ. Khóa không đi vào dòng lệnh, biến môi trường hoặc tệp cấu hình thường. Không thể bảo đảm xóa mọi bản sao của chuỗi trong Python, trình duyệt, tiến trình ngoài, swap hoặc crash dump. Chỉ chạy trong môi trường cục bộ tin cậy. Không ghi phiên qua proxy, công cụ thu request hay nhật ký gỡ lỗi.

Lượt đầu giữ nguyên đặc trưng AWID. Chỉ các khung dữ liệu Protected trực tiếp giữa AP và thiết bị được chuyển đến lượt đọc có khóa. Hai lượt phải khớp thông tin khung nguồn. `readable` và `unreadable` đếm các khung dữ liệu có và chưa có giao thức bên trong, bỏ qua null-data. `decrypted` chỉ tăng khi lượt bổ sung làm xuất hiện giao thức trước đó chưa có. `success_rate` bằng `decrypted / protected` và để trống nếu không có khung Protected. Không đọc thêm được có thể do sai phạm vi, khóa không phù hợp, khung cắt hoặc kiểu mã hóa không hỗ trợ. Chỉ số này không đo khả năng giải mã TLS, QUIC hoặc DNS mã hóa.
