# Bảo vệ đề tài · Xây dựng AI phát hiện tấn công mạng trong WiFi

## Lời mở đầu

WiFi Sentinel AI hỗ trợ người vận hành đọc khung Wi-Fi, tìm dự đoán cần xem xét và kiểm tra bằng chứng. Em giữ mô hình LightGBM đã huấn luyện, kiểm tra lại kết quả trên AWID 2 và bổ sung cách giải thích từng mẫu. Em phân biệt rõ kết quả trên dataset, cảnh báo cần xem xét và kết luận sau điều tra.

## Hai dòng để trình bày XAI

Nguồn cục bộ là dòng 1 của hai file trong work/demo-offline/02-Doi-chieu. Mở lại đúng file, lọc dòng 1, xem cả hai lớp. Các con số dưới đây được tính bằng booster hiện có, làm tròn khi trình bày. Chi tiết ở work/wids-audit/xai-examples.json.

| Mẫu có nhãn Flooding | Điểm Normal | Điểm Flooding | Nền Flooding | Tổng 75 đóng góp | Điểm thô Flooding |
|---|---:|---:|---:|---:|---:|
| 02-nhan-goc.csv | 0,390393 | 0,607962 | −9,822102 | +7,239287 | −2,582816 |
| 05-nhan-goc.csv | 0,998938 | 0,000061 | −9,822102 | +2,044501 | −7,777601 |

Ở mẫu 05, feat_63 có giá trị 4 và cộng khoảng 2,373 vào điểm thô Flooding. Tuy nhiên điểm thô cuối của Normal là 1,928746, lớn hơn −7,777601. Lớp Normal thắng dù một đặc trưng ủng hộ Flooding. feat_109 thiếu và đóng góp khoảng −0,685 cho Flooding vì cây vẫn định tuyến giá trị thiếu. Không thể quy lỗi cho một trường duy nhất. Hai dòng được chọn có chủ đích, không dùng để ước lượng hiệu quả chung.

## 36 câu hỏi phản biện

### Dữ liệu và mô hình

1. **Đơn vị dự đoán là gì?** Một dòng AWID hoặc một khung 802.11 được giải mã phù hợp. Nhiều dòng có thể thuộc một sự kiện.
2. **Vì sao 154 và 75 cùng đúng?** AWID có 154 trường đầu vào. Artifact giữ danh sách con 75 trường theo thứ tự cụ thể. Cột 155 chứa nhãn khi có.
3. **Có dùng nhãn để dự đoán không?** Không. Bộ đọc tách nhãn trước suy luận. Đối chiếu cặp 154 và 155 cột kiểm tra tính nhất quán này.
4. **Vì sao chọn LightGBM?** Đây là bộ phân loại cây tăng cường đã có cho dữ liệu bảng. Có thể chạy trên CPU, xử lý NaN và tính đóng góp. Chưa thực hiện thí nghiệm so hơn kém với mô hình khác.
5. **Vì sao không lấy 75 cột đầu?** Thứ tự và vị trí lấy từ model_features.pkl, kiểm tra với tên trong booster. Đổi thứ tự làm thay đổi ý nghĩa phép chia cây.
6. **feat_63 nghĩa là gì?** Bảng AWID đã đối chiếu xác định wlan.fc.type_subtype. Chỉ nhìn số 63 không đủ để đặt tên.
7. **Dữ liệu thiếu xử lý thế nào?** Chuyển trường thực sự vắng thành NaN. Giá trị sai kiểu bị từ chối. Dòng không quan sát được gì là thiếu dữ liệu.
8. **Score 0,99 có đảm bảo đúng không?** Không. Đây là điểm phân loại chưa hiệu chỉnh. Dòng đầu file 05 là phản ví dụ.
9. **Tại sao báo cáo Macro-F1?** Mỗi lớp có trọng số bằng nhau, giúp thấy tác động khi một lớp ít mẫu bị bỏ sót.
10. **Weighted-F1 tính thế nào?** Lấy F1 từng lớp nhân số mẫu thật của lớp đó, cộng và chia cho tổng số mẫu được đánh giá.
11. **Precision và Recall khác nhau thế nào?** Precision chia số đúng của lớp cho tổng dự đoán thuộc lớp. Recall chia cho tổng mẫu thật của lớp.
12. **Đọc ma trận theo hướng nào?** Hàng là thật, cột là dự đoán. Ô Flooding–Normal thuộc hàng Flooding và là một bỏ sót.
13. **FP và FN được định nghĩa ra sao?** Gộp ba nhóm tấn công thành dương. Normal bị xếp thành nhóm tấn công là FP. Chiều ngược lại là FN.
14. **Nhầm Injection thành Flooding có phải FN nhị phân?** Không. Đây là lỗi đa lớp, với lớp Injection là FN một-chọi-phần-còn-lại, còn bài toán nhị phân vẫn nhận ra nhóm tấn công.
15. **Vì sao Accuracy cao mà Flooding yếu?** Normal chiếm phần lớn dataset. Accuracy đếm theo dòng nên dễ che khuất recall thấp của lớp ít mẫu.
16. **Có thể nói AI đã tốt hơn không?** Không. Mục tiêu đợt này là giữ dự đoán và tăng khả năng kiểm tra. Muốn khẳng định cải thiện cần đánh giá phù hợp trên dữ liệu tách biệt.
17. **Đã loại trừ rò rỉ dữ liệu chưa?** Chưa có Train tương ứng để kiểm tra trùng dòng và phiên. Pipeline huấn luyện cũ còn có rủi ro dùng thông tin lỗi chuyển đổi của Test khi chọn cột.
18. **Vì sao không coi demo 06 là holdout mới?** File này ghép lại các ví dụ AWID đã chọn, kể cả các tình huống cố ý minh họa lỗi.

### Giải thích và kiểm chứng

19. **XAI lấy từ đâu?** Gọi pred_contrib trên booster thật với đúng vector đã đưa vào phân loại. Mỗi lớp trả 75 đóng góp và một nền.
20. **Kiểm tra tổng bằng cách nào?** So nền cộng đủ 75 số với raw_score cùng lớp, rồi đối chiếu softmax của bốn điểm thô với điểm lưu.
21. **Tại sao tổng Top 5 khác raw score?** Top 5 bỏ qua 70 đóng góp khác và chưa bao gồm nền. Giao diện luôn tính tổng đủ.
22. **Đóng góp âm nghĩa là gì?** Trường này kéo điểm thô của lớp đang xem xuống so với nền trong phép phân rã, không đồng nghĩa trường đó an toàn.
23. **Vì sao giá trị thiếu có đóng góp?** Cây có nhánh mặc định khi thiếu. Cách đi qua nhánh này vẫn ảnh hưởng đầu ra.
24. **Feature importance khác gì?** Importance mô tả toàn mô hình theo tiêu chí như số lần chia. Giải thích cục bộ thay đổi theo mẫu và lớp.
25. **XAI có chứng minh nguyên nhân tấn công không?** Không. Đó là giải thích phép tính của mô hình. Cần log AP, thời gian và bằng chứng độc lập để kết luận.
26. **Tại sao có lịch sử nhưng không mở được XAI?** Vector đầu vào nằm trong bộ nhớ tạm có giới hạn. Sau khi đóng chương trình hoặc bị loại khỏi cache, cần phân tích lại file.

### Mạng không dây và vận hành

27. **Ba loại khung chính là gì?** Management phục vụ quản lý, Control điều phối truyền và xác nhận, Data mang dữ liệu hoặc tín hiệu liên quan truyền dữ liệu.
28. **Vì sao cần To DS và From DS?** Chúng giúp xác định hướng qua hệ thống phân phối. Bên phát trên sóng có thể khác địa chỉ nguồn đầu cuối.
29. **Retry nhiều có phải DoS?** Suy hao, tranh chấp kênh và nhiễu cũng gây truyền lại. Cần so với tải và nhật ký, không kết luận từ cờ này.
30. **Vì sao không dùng Ethernet làm Wi-Fi?** Nó thiếu ngữ cảnh MAC 802.11 và thông tin vô tuyến cần cho ánh xạ. Gán số 0 sẽ thay đổi ngữ nghĩa.
31. **Wireshark, TShark, Dumpcap và Npcap khác nhau thế nào?** Wireshark là giao diện phân tích, TShark giải mã dòng lệnh, Dumpcap thu khung và Npcap cung cấp đường truy cập thiết bị Windows.
32. **Raw 802.11 đã bật sao chưa nghiệm thu?** Driver và adapter phải cung cấp kiểu liên kết phù hợp, đúng kênh và có khung giải mã được. Cần thêm bằng chứng Start/Stop và khôi phục thật.
33. **Phân biệt Offline, Replay, Live?** Offline xử lý tệp, Replay đọc bản ghi theo nhịp nguồn, Live nhận khung mới từ adapter được phép.
34. **Vì sao hai dòng đều có nhãn Flooding mà AI lại đoán khác nhau?** AI tính điểm từ 75 trường đầu vào của từng dòng. Nhãn gốc chỉ dùng để đối chiếu. Mở dòng 1 của file 02 và 05, chọn cùng lớp Flooding trong Giải thích AI rồi so các trường làm tăng hoặc giảm điểm.
35. **Protected, PMF và WPA3 có giống nhau?** Protected là cờ của khung. PMF bảo vệ một số khung quản lý. WPA3 là nhóm yêu cầu bảo mật. Cần xem RSN, AKM và thương lượng thực tế.
36. **Có chặn được tấn công hay đọc được RADIUS không?** Công cụ hỗ trợ WIDS thụ động. Không tự chặn. Chưa có log xác thực RADIUS hay nguồn đo phổ để triển khai kiểm chứng tương ứng.

Xem [kịch bản demo](DEMO_SCENARIO.md), [đối chiếu bài học](KNOWLEDGE_MAPPING.md) và [báo cáo](TEST_REPORT.md).
