# Quy tắc phát hiện thụ động

[RuleEngine](backend/app/core/network/rules.py) sử dụng thời gian trong capture. Mỗi phiên khởi tạo trạng thái riêng. Quy tắc chạy cả khi chưa huấn luyện mô hình mạng. Sự kiện lưu mã quy tắc, mức ưu tiên, nguồn, điều kiện, ngưỡng, cửa sổ, gói/luồng, bằng chứng, mức tin cậy định tính, nguyên nhân có thể gây nhầm và khuyến nghị. Không có phản ứng tự động lên mạng.

## Cấu hình

Đọc `GET /api/network/config` và gửi lại cấu hình đầy đủ bằng `PUT /api/network/config` sau khi sửa. Các trường không gửi sẽ nhận giá trị mặc định. Cấu hình dùng cho lần phân tích mới. Danh sách `local_networks` nhận CIDR. `gateways` và `trusted_dns` nhận địa chỉ IP do quản trị viên xác nhận, tối đa 12 mục mỗi danh sách. Danh sách rỗng tắt điều kiện tương ứng. Không tự tạo danh sách tin cậy từ lưu lượng đầu phiên.

`window` mặc định 10 giây, cho phép 1–300 giây. `cooldown` mặc định 30 giây, cho phép 1–3.600 giây. Trong khoảng này bộ phát hiện gộp dấu hiệu trùng bằng cách chỉ phát sự kiện đầu cho cùng quy tắc, interface, VLAN và đối tượng đang xét. Bộ đếm cửa sổ vẫn cập nhật. Ngưỡng trong `thresholds` là số nguyên dương. Các con số dưới đây là cấu hình ban đầu để hiệu chỉnh bằng dữ liệu được phép, chưa được hiệu chuẩn thành xác suất bị tấn công.

| Mã | Khóa và mặc định | Điều kiện trên một cửa sổ |
|---|---|---|
| ARP-01 | `arp_changes` = 2 | Hai lần đổi MAC quảng bá cùng IP. Với gateway đã khai báo, cảnh báo từ lần đổi đầu. |
| ARP-02 | `arp_replies` = 30 | Phản hồi cùng IP thiếu yêu cầu tương ứng hoặc MAC nguồn khác MAC bên gửi trong ARP. |
| ARP-03 | `gratuitous_arp` = 15 | Quá nhiều thông báo Gratuitous ARP cùng IP. |
| TCP-01 | `syn` = 100 | Nhiều bắt tay khác nhau tập trung cùng IP và cổng đích, có thêm bằng chứng thiếu hoàn tất và mất cân đối. |
| TCP-02 | `ports` = 30 | SYN mới từ một IP tới nhiều cổng khác nhau của cùng máy đích. |
| TCP-03 | `rst` = 50 | Nhiều cờ RST từ cùng nguồn. |
| IP-01 | `icmp` = 300 | ICMP Echo Request loại 8 hoặc ICMPv6 loại 128 cùng đích. |
| IP-02 | `udp` = 1.000 | Gói UDP tập trung cùng IP và cổng đích. |
| IP-03 | `volume_bytes` = 10.000.000 | Đạt ngưỡng byte từ một nguồn và ít nhất gấp bốn lần đường cơ sở. |
| IP-04 | Mốc mẫu cố định | Nguồn có ít nhất 100 gói ở mức cơ sở và 100 gói hiện tại. Giao thức giao vận từ dưới 1% tăng lên ít nhất 75%. |
| DNS-01 | `dns_unmatched` = 8 | Nhiều phản hồi chưa ghép từ cùng máy chủ đến cùng thiết bị, hoặc có bằng chứng mâu thuẫn hay vi phạm danh sách DNS. |
| DNS-02 | `dns_tunnel` = 25 | Cụm truy vấn cùng thiết bị và hậu tố có nhãn khác thường, độ đa dạng cao và tín hiệu bổ sung. |
| DNS-03 | `dns_flood` = 200 | Nhiều truy vấn tới cùng máy chủ DNS. |

## Quy tắc danh tính Wi-Fi (BSSID ↔ SSID)

[IdentityRules](backend/app/core/identity_rules.py) chạy trên beacon và probe response, độc lập với
mô hình. Lý do tồn tại: trên bộ đặc trưng sạch, model phân loại Impersonation chỉ đạt recall
**7.3%** vì tín hiệu duy nhất phân biệt lớp đó trong AWID là RSSI — tức vị trí phòng đo, không
phải hành vi. Quan hệ địa chỉ là phần chuyển được giữa các tập, nên nó được kiểm tra tất định
thay vì hỏi model.

Mỗi phát hiện là một phát biểu khẳng định được về **hai** quan sát. Không suy luận từ im lặng,
từ trường thiếu, hay từ một khung đơn lẻ.

| Mã | Điều kiện | Mức | Vì sao |
|---|---|---|---|
| `SSID_TWIN_SAME_CHANNEL` | Cùng SSID, **cùng kênh**, BSSID khác **OUI nhà sản xuất** | high | Hình dạng của evil twin. Cùng SSID khác kênh là cặp 2.4/5 GHz hợp lệ; cùng OUI là AP nhiều BSSID ảo hợp lệ — cả hai bị loại. |
| `BSSID_SECURITY_CHANGED` | Cùng BSSID công bố cấu hình bảo mật khác lần trước | medium, **high** nếu tụt cấp | WPA2 → WEP hoặc WPA2 → mở là tấn công hạ cấp. Nâng cấp WEP → WPA2 là đổi cấu hình bình thường. |
| `BSSID_MULTIPLE_SSIDS` | Một BSSID quảng bá nhiều SSID | medium | AP nhiều BSSID ảo hợp lệ cũng làm điều này; cần đối chiếu cấu hình. |
| `BSSID_CHANNEL_MOVED` | Cùng BSSID đổi kênh | low | Roaming, DFS, đổi cấu hình. Tín hiệu yếu, không tự kết luận. |

Cấp bảo mật được so theo **thứ hạng**, không phải boolean: `Privacy=1` đơn thuần là WEP, yếu hơn
WPA2. Chuỗi rỗng nghĩa là khung không mang trường bảo mật nào — **chưa quan sát được**, không
phải mạng mở, nên không tạo phát hiện.

Mỗi phát hiện vào cùng `threat_policy` với dự đoán của model, nhưng qua nhánh riêng: một phát
hiện là một bằng chứng, không phải một mẫu thống kê, nên `MIN_RULE_SAMPLES = 1` thay vì 3. Alert
mang `origin = rule_based`, `basis = address_rule`, `class_id = 2` và giữ `attack_confirmed = False`.

Trạng thái có giới hạn: 4096 BSSID, 2048 SSID, 256 phát hiện mỗi phiên. Bộ đếm
`bssids_dropped`/`ssids_dropped` báo phần bị loại thay vì quên im lặng.

### Kết quả đo trên capture thật

| Capture | Nội dung | Phát hiện |
|---|---|---|
| `mon0test.pcapng` | 474 khung, có beacon FLOODTEST từ BSSID của "Nhat Phat Tokyo" | 2 (`BSSID_MULTIPLE_SSIDS`, `BSSID_SECURITY_CHANGED`) |
| `inj.pcapng` | 11.418 khung, cùng beacon giả | 2, cùng loại |
| `t.pcapng` | 1.296 khung lưu lượng sạch | **0** |
| `ours_only.pcapng` | 3.767 probe response | **0** (không có beacon/probe response mang ESS) |
| `real_bssid.pcapng` | 6.885 khung, 96 quảng bá, 40 mạng thật | **0** |

Hai điểm đáng chú ý. Thứ nhất, `real_bssid.pcapng` chứa 40 BSSID thật, gồm nhiều cặp 2.4/5 GHz
cùng SSID và nhiều cụm BSSID ảo cùng OUI — phiên bản đầu của luật bắn 4 cảnh báo giả trên chính
cặp đó. Sau khi thêm điều kiện cùng-kênh và khác-OUI, nó về 0. Thứ hai, `ours_only.pcapng` là
probe response tiếp thị không mang `wlan.fixed.capabilities.ess`, nên bị loại đúng — một khung
không tự nhận là AP thì không có tư cách gì để so danh tính.

## Cách đọc bằng chứng

**ARP.** Bảng lưu MAC công bố gần nhất, thời điểm và lịch sử quan sát trong phiên, tách interface và VLAN. Loại địa chỉ nguồn 0.0.0.0 khỏi học ánh xạ. Đối chiếu MAC cũ, MAC mới và lần đổi gần nhất với nhật ký DHCP, gateway dự phòng, proxy ARP và thay đổi thiết bị. Phiên mới cần quan sát lại cơ sở. Đừng dùng bảng này để tự động chặn MAC.

**TCP.** Mỗi SYN đầu của luồng bắt đầu một phép quan sát. Truyền lại cùng SYN không tạo thêm lần thử. Chờ thời gian nhỏ hơn giữa 1 giây và 1/4 cửa sổ trước khi xét. Không kéo dài đồng hồ giả khi hết tệp. Đếm SYN-ACK, ACK hoàn tất và RST theo luồng. TCP-01 cần ít nhất 80% lần thử chưa hoàn thành sau khi loại RST, tối đa 20% hoàn tất và một trong hai dấu hiệu sau.

- SYN-ACK tối đa 25% số lần thử.
- Số lần thử cao ít nhất ba lần đường cơ sở đã có từ hai kỳ.

Dữ liệu một chiều làm giảm độ tin cậy. Một dịch vụ quá tải, kiểm kê tài sản, kiểm tra sức khỏe và nguồn sau NAT có thể tạo ra lưu lượng tương tự. Đối chiếu số kết nối trên máy chủ và chất lượng thu trước khi kết luận.

**DNS.** DNS-01 tách ba tình huống. Danh sách máy chủ được cấu hình nhưng có phản hồi từ nguồn khác là dấu hiệu chính sách với độ tin cậy thấp. Nhiều phản hồi không ghép được có thể do bắt đầu thu muộn. Hai phản hồi không cắt ngắn cho cùng giao dịch có mã khác nhau hoặc hai tập địa chỉ khác nhau là bằng chứng mạnh hơn. Nếu trước khi TTL cũ hết hạn tập địa chỉ thay đổi hoàn toàn và TTL mới dưới 1/10 mức cũ, thêm ngữ cảnh này vào bằng chứng khi có dấu hiệu khác. Đổi địa chỉ hoặc TTL riêng lẻ không kích hoạt quy tắc.

DNS-02 nhóm theo thiết bị và hai nhãn cuối của tên miền. Đây là phép xấp xỉ, có thể gộp nhầm nhiều tổ chức dùng chung hậu tố như `com.vn`. Phần trước hậu tố được đánh giá theo độ dài, số nhãn, entropy Shannon và tỷ lệ ký tự ngoài a–z. Một tên được đánh dấu khác thường nếu có nhãn dài từ 24 ký tự, tổng tiền tố từ 40 ký tự hoặc ít nhất 7 nhãn, đồng thời entropy từ 3,5 bit/ký tự hoặc tỷ lệ ký tự ngoài a–z từ 35%.

Khi đạt ngưỡng truy vấn, ít nhất 75% số tên phải khác nhau và 60% truy vấn có cấu trúc khác thường. Cần thêm một tín hiệu gồm TXT từ 25%, NXDOMAIN từ 30% trên số truy vấn, tên khác thường từ 90%, tần suất gấp ba mức cơ sở, hoặc số byte gửi ít nhất gấp 1,5 lần byte phản hồi khi có phản hồi cho ít nhất một nửa số truy vấn. Công cụ đo từ xa, CDN, sản phẩm bảo mật và cơ chế định danh tự động cũng có thể đạt các điều kiện này. Xem [quy tắc ghép DNS](DNS_ANALYSIS.md) trước khi đánh giá.

## Giới hạn và hiệu chỉnh

Các đường cơ sở dùng trung bình trượt hàm mũ, trọng số 0,25 cho số liệu mới, khởi tạo bằng kỳ đầu. Cần ít nhất hai lần cập nhật cho điều kiện tăng đột biến. Sau khoảng trống lớn hơn hai cửa sổ, bắt đầu học lại. Không lấy dữ liệu tương lai để gán nhãn cho gói cũ.

Trạng thái theo dõi có giới hạn 8.192 cửa sổ, 65.536 phép đo và 32.768 lần bắt tay chờ. Khi quá tải, bộ phát hiện bỏ trạng thái lâu không dùng và tăng `rule_evictions`. Cửa sổ quá rộng hoặc ngưỡng cao hơn sức chứa có thể làm bỏ sót dấu hiệu. Đồng hồ lệch giữa các interface, gói đến sai thứ tự và khung bị cắt cũng làm giảm độ bao phủ.

Để hiệu chỉnh, chọn các phiên được xác nhận đại diện cho giờ cao điểm, giờ thấp điểm và tác vụ định kỳ. Ghi lại cấu hình, số cảnh báo theo thiết bị và nhận xét của người kiểm tra. Đổi từng ngưỡng một rồi so sánh trên các phiên khác ngày. Chỉ đánh giá precision, recall hoặc tỷ lệ báo sai khi có nhãn độc lập. Mức ưu tiên và mức tin cậy của quy tắc không cộng hoặc lấy trung bình với điểm mô hình.
