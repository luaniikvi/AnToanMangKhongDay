# Phân tích DNS

## Dữ liệu nhìn thấy

[Bộ phân tích DNS](backend/app/core/network/dns.py) nhận các trường do TShark giải mã được trên TCP hoặc UDP. Với DNS thông thường, `client` và `server` được chuẩn hóa theo chiều truy vấn dù đang xem gói phản hồi. `src_ip` và `dst_ip` giữ chiều thực của gói. Phân biệt hai cặp này khi đối chiếu Wireshark.

| Nhóm | Trường và ý nghĩa |
|---|---|
| Câu hỏi | `domain` chuẩn hóa chữ thường và bỏ dấu chấm cuối, `query_type`, `query_class`, `transaction_id`, `response`. Nhận diện A, AAAA, CNAME, MX, NS, PTR, SRV, TXT, SOA, HTTPS và một số loại DNSSEC. Mã chưa biết hiển thị bằng số. |
| Phản hồi | `rcode`, `answers` cho địa chỉ A/AAAA, `ttls` tính bằng giây, `record_types` và `targets` cho các đích CNAME, NS, PTR, MX hoặc SRV khi có. Chỉ nhận diện loại TXT, bỏ nội dung. |
| Đối chiếu | `query_frame` liên kết về số khung truy vấn, `response_ms` là thời gian từ lần hỏi đầu đến phản hồi. `matched` để trống khi không có căn cứ để ghép. |
| Chất lượng | `truncated` là cờ DNS TC. `ambiguous` đánh dấu nhiều câu hỏi hoặc nhiều bản tin bị dồn vào cùng hàng TShark. `retry_of` cho biết số khung được gửi lại. |

TShark có thể trả về nhiều bản ghi và nhiều section trong một dòng trường. Mỗi nhóm địa chỉ A, AAAA, TTL và loại bản ghi được giới hạn 32 phần tử, mỗi nhóm đích tên miền tối đa 8. TTL và IP là các danh sách quan sát độc lập, không ghép theo vị trí. Khi cần phân biệt Answer với Authority hoặc Additional, mở cây DNS của khung gốc trong Wireshark. Xem [tham chiếu trường DNS](https://www.wireshark.org/docs/dfref/d/dns.html).

## Ghép giao dịch

Khóa ghép nằm trong một phiên và gồm section/interface, VLAN, giao vận, mã luồng, IP và cổng của hai phía theo vai trò, transaction ID, tên, loại và lớp câu hỏi. VLAN và lớp câu hỏi có thể thiếu ở cả hai phía. Một phản hồi chỉ ghép được nếu truy vấn đi trước và độ trễ không vượt `dns_timeout`, mặc định 15 giây. Truy vấn có cùng ID trên cổng, tên miền hoặc giao diện khác vẫn là giao dịch khác.

1. Truy vấn lặp lại nguyên khóa trong khi chờ được tính là lần thử lại. Bộ đếm gói truy vấn vẫn tăng.
2. Phản hồi đầu tiên hợp lệ khép giao dịch. Một truy vấn mới sau đó có thể dùng lại cùng ID.
3. Phản hồi bổ sung trước truy vấn mới có cờ `repeat_response`. Nếu cả hai phản hồi đầy đủ nhưng mã trả lời hoặc tập IP khác nhau, `conflict` giữ bằng chứng của phản hồi trước.
4. Một phản hồi đến trước truy vấn, sau thời hạn hoặc không khớp ngữ cảnh có thể thuộc đoạn capture bị thiếu. Bản ghi thiếu định danh, thời gian hoặc mơ hồ được tính vào `unpairable`, không ghép đoán.

Bảng ghép giữ tối đa 8.192 khóa. `evictions` tăng khi phải bỏ khóa cũ để nhận khóa mới. Các giao dịch vượt thời hạn hoặc bị loại do giới hạn có thể làm giảm số phản hồi ghép được.

## Đọc biểu đồ

- `queries` và `responses` đếm hàng DNS nhìn thấy. Với nhiều thông điệp trong cùng một gói, đây là số hàng TShark, không phải tổng số câu hỏi trong tất cả thông điệp. Mỗi hàng mơ hồ dùng câu hỏi đầu để hiển thị và không tham gia ghép.
- `unanswered = queries − matched − retries` đếm truy vấn chưa có phản hồi được ghép, gồm cả truy vấn chưa thể ghép. Trong phiên đang chạy, số này có thể giảm khi phản hồi đến. Không coi đây là tỷ lệ mất gói.
- `rcodes` đếm mọi mã phản hồi. `success_rate` và `failure_rate` dùng riêng phản hồi đầu tiên ghép được có mã. NOERROR được tính thành công ở mức giao thức, kể cả khi không có bản ghi phù hợp. NXDOMAIN, SERVFAIL, REFUSED và các mã lỗi khác nằm trong nhóm thất bại. Nếu mẫu số bằng 0, để trống tỷ lệ.
- `latency_ms` là các khoảng rời nhau. Mỗi quan sát chỉ vào ngưỡng trên đầu tiên thỏa mãn, lần lượt dưới 1, 5, 20, 50, 100, 250, 1.000 ms hoặc từ 1.000 ms trở lên. Ví dụ nhãn `<20` bao gồm từ 5 đến dưới 20 ms.
- Xếp hạng tên miền, máy chủ và máy khách tính theo truy vấn, kể cả thử lại. Đồ thị thời gian dùng cùng khoảng đo với biểu đồ lưu lượng mạng.

## mDNS và DNS mã hóa

mDNS nhận diện bằng lớp mDNS hoặc cổng 5353 khi có trường DNS. Hỏi và đáp mDNS được đếm riêng. Đích multicast không phải địa chỉ của một máy phân giải duy nhất. Không ghép kiểu DNS unicast và không áp dụng quy tắc DNS unicast cho nhóm này.

DoH, DoT và DoQ thường chỉ để lộ thông tin IP, cổng và lớp giao vận hoặc TLS/QUIC. Cổng 443 hoặc 853 không chứng minh có tên miền nào được truy vấn. Khi không có trường DNS được giải mã hợp lệ, các gói đó không tăng bộ đếm DNS. Đọc được 802.11 bên dưới không làm lộ nội dung TLS.

## Điều tra một dấu hiệu

Từ bảng DNS, mở chi tiết một phản hồi rồi đối chiếu `query_frame`, `flow_id`, ID và dạng câu hỏi. Lọc cùng địa chỉ máy khách ở bảng gói và cảnh báo. So sánh với bảng phân giải được duyệt cho VLAN, log máy chủ và thời điểm đổi mạng. Một IP hoặc TTL thay đổi có thể do CDN, cache hoặc split DNS. Điều kiện sinh dấu hiệu và giới hạn của từng quy tắc được mô tả trong [DETECTION_RULES.md](DETECTION_RULES.md).
