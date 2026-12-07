# Live Wi-Fi Monitoring và USB adapter trên Windows

**Cập nhật USB 07/12/2026:** UB91/AR9271 đã được cài đúng một driver từ Windows Update theo yêu cầu người dùng; driver2.0.0.32 có chữ ký Microsoft, USB tên **Wi-Fi**, GUID555BCE4B-713B-4E2E-9132-DB5D5D6114D7. PnP không còn lỗi28; app nhận USB và WlanHelper báo monitor được hỗ trợ. Intel **Wi-Fi2** là card khác, vẫn giữ kết nối. Chẩn đoán này chưa chứng minh capture thật. Khi kiểm tra, Intel ở kênh161 và USB ở kênh1, nên không dùng ngay BSSID5GHz của Intel để chờ USB thu; chuẩn bị mạng2.4GHz được phép, đúng kênh, rồi làm bước Start bên dưới. Kết nối USB tới mạng nhà bằng Windows có thể giúp chọn kênh trước; người dùng tự thực hiện kết nối, ứng dụng không tự connect/set kênh. Không đổi monitor mode trước Start. Chi tiết trong [PROGRESS](../PROGRESS.md).

## Trạng thái hiện tại — 05/12/2026

Chẩn đoán chỉ đọc nhận8 interface. Dumpcap/TShark5.0.0 nhận Npcap1.90; service chạy, DLL có, `Dot11Support=true`, `AdminOnly=false`. AX201160MHz/driver23.120.0.3 chỉ báo managed/current EN10MB-DOCSIS; blocker còn **monitor_unsupported**. Raw-disabled là evidence lịch sử Phase5–7, không phải trạng thái hiện tại. Audit không capture, đổi driver/Registry/mode hoặc cấu hình mạng.

Physical Live: **BLOCKED BY HARDWARE**. Module/pipeline thật vẫn giữ nguyên; tests process/driver/USB doubles chỉ kiểm tra phần mềm, không chứng minh capture thật. Evidence: work/audit_hardware.json, [FINAL_AUDIT](../FINAL_AUDIT.md).

## Sau khi có USB phù hợp

**Cập nhật chọn mạng 07/12/2026:** Live tự đọc Wi-Fi đang kết nối bằng Windows Native Wi-Fi API và điền SSID/BSSID; không gọi scan, connect, disconnect hoặc capture. Một kết nối được chọn sẵn; nhiều kết nối cần chọn đúng tên. **Đọc lại Wi-Fi** đọc mới dữ liệu. Mạng đích có thể được đọc từ Intel đang nối Internet trong khi USB khác thu dữ liệu; chọn thiết bị capture riêng. Windows từ chối quyền đọc hoặc mất kết nối có trạng thái rõ và fallback nhập thủ công. Đổi mạng/BSSID cần xác nhận lại quyền giám sát. Tự điền không thay đổi monitor-mode gate.

1. Kiểm tra nhà sản xuất/driver hỗ trợ monitor mode **trên Windows với Npcap/Native WiFi**, đúng OS của mình. Khả năng monitor mode trên Linux hoặc chỉ bật raw802.11 chưa chứng minh Windows capture. Npcap nêu không phải mọi phần cứng/driver đều hỗ trợ Native WiFi. [Npcap guide](https://npcap.com/guide/npcap-users-guide.html)
2. Cắm USB, xác định đúng thiết bị/friendly name/GUID trong Windows. Cài driver nếu cần là bước hệ thống riêng do người dùng chủ động thực hiện từ vendor; app không cài/nâng quyền. Giữ Intel cho Internet.
3. Chạy start.bat → Live Monitoring → **Nhận diện lại interface** → chọn USB. Không cần sửa tên card trong code. ID dựa trên interface name/GUID thật được Dumpcap enumerate, không hardcode AX201/Wi-Fi2.
4. Refresh giữ lựa chọn còn tồn tại và đọc lại chẩn đoán. Adapter rút mất khỏi list/cache; kiểm tra driver/mode/link types/blocker của chính USB trong **Xem bằng chứng chẩn đoán**.
5. `dumpcap -D` liệt kê interface, `-L` hỏi link types hiện tại. `-I` yêu cầu monitor mode, có thể làm adapter đó mất kết nối; chỉ được dùng sau Start được xác nhận. Có raw link type được công bố vẫn cần quan sát frame thật. [Dumpcap manual](https://www.wireshark.org/docs/man-pages/dumpcap.html)

Có thể lưu chẩn đoán chỉ đọc bằng CLI, thay description bằng tên thực được enumerate:

```powershell
cd D:\AnToanMangKhongDay-main
.\.venv\Scripts\python.exe -B scripts\diagnose_capture.py --interface-description 'Ten USB Wi-Fi thuc te' --output work\usb-hardware-check.json
```

## Start và Stop trong lab được cấp phép

1. Trong **Wi-Fi cần giám sát**, chọn tên mạng được phép. Ứng dụng tự điền BSSID từ kết nối Windows; dùng **Đọc lại Wi-Fi** sau khi đổi mạng. Có thể mở phần thủ công nếu cần dùng BSSID khác. Chỉ xác nhận quyền với mạng mình thực sự được phép giám sát; không gửi định danh/capture ra ngoài.
2. USB phải ở kênh lab phù hợp. Ô **tần số mong đợi (MHz)** chỉ đối chiếu Radiotap, **không tự đặt/hop kênh**. Cấu hình kênh bằng công cụ vendor nếu cần phải được làm thủ công có phép; không đổi Intel đang nối Internet.
3. Chọn USB ở **Thiết bị thu Wi-Fi**, kiểm tra tên mạng/BSSID tự điền, thời lượng ngắn (ví dụ30 giây), tần số nếu biết (trong tùy chỉnh, có thể để trống). Chỉ bật lưu PCAP khi cần và chấp nhận quota.
4. Đọc/tick quyền giám sát và ảnh hưởng monitor mode, rồi Start Monitoring. Không bypass blocker hoặc dùng Ethernet thay Wi-Fi. Không nâng quyền toàn bộ backend tự động.
5. Chờ starting → verifying802.11 → running. Chỉ capture_verified=true sau decoded frame802.11 hợp lệ; interface/header Radiotap xuất hiện chưa đủ.
6. Quan sát rate của BSSID lọc, samples, score/category/coverage/quality, latency, queue/drop và policy event. Kernel/driver drops hiện null/chưa đo, **không phải0**. Label/score không chứng nhận tấn công hay mạng an toàn.
7. Stop → chờ inactive/terminal/cleanup. Chỉ khôi phục GUID đã chọn khi child capture đã khởi động và có yêu cầu monitor mode. Chưa spawn hoặc không yêu cầu đổi mode thì không gọi setter khôi phục. Trạng thái cần thủ công phải được kiểm tra, không báo khôi phục thành công giả.
8. Xem history/alerts, review và export từ phiên hoàn tất. Source chủ động lưu có thể Replay, luôn nhãn REPLAY.

Luồng: **USB được chọn → Npcap/Dumpcap → bounded complete-frame queue → TShark → AWID75/preprocessing → LightGBM → event policy → sqlite3 → WebSocket/REST → dashboard**. Không injection/jamming/deauthentication/tự ngắt thiết bị.

## Chẩn đoán lỗi

**Phiên thực07/12/2026:** USB đã vào monitor nhưng thu0 frame; khi dừng, WlanHelper thường bị Access denied. Thử khôi phục có quyền admin báo Success nhưng chưa đổi mode thực; khởi động lại riêng USB bằng PnPUtil đã đưa về managed, Intel vẫn Up. Không nâng quyền toàn backend. Nếu gặp lại, dừng phiên, khôi phục/reset đúng USB rồi đọc lại mode trước khi coi đã xong; không chỉ tin chữ Success. Backend cleanup-failed cần khởi động lại. Bản sửa giữ cả lỗi thu và lỗi khôi phục; không thể dựng lại lỗi thu gốc đã bị bản cũ ghi đè. Mạng đích lúc thử ở kênh161, USB ở kênh1; nhập2412 vào form không đặt kênh. Chuẩn bị kết nối USB tới mạng nhà2.4GHz được phép rồi kiểm tra đúng BSSID/kênh trước Start tiếp.

| Mã/trạng thái | Diễn giải |
|---|---|
| Missing tool/driver/service | Đọc evidence; cài/chạy driver là bước hệ thống riêng |
| monitor_unsupported | Driver hiện không công bố monitor mode; không suy ra card vĩnh viễn không hỗ trợ |
| capture_permissions | Thiếu quyền được tiến trình báo; không auto-elevate toàn web app |
| wrong_link_type/not_80211 | Không có frame802.11 phù hợp, Ethernet bị từ chối |
| no_observed_traffic | Chưa thấy frame; kênh sai, traffic yên, tín hiệu/driver chưa được xác định nguyên nhân |
| wrong_channel | Tần số quan sát khác giá trị yêu cầu; dừng/đối chiếu |
| USB rút/child lỗi | Ghi stderr/exit code, dọn child/reader/temp, invalidated evidence tạm. Đã test child lỗi giả lập; chưa rút USB thật |
| Quota/drop | Limits tính cả file đang hoạt động; không che drop hoặc hứa xử lý mọi frame |
| Manual restore/verification | Kiểm tra adapter được chọn sau Stop; không tác động adapter khác |

## Biên bản nghiệm thu sau khi mua USB

Lưu OS/card/driver/Npcap/TShark, quyền thu/BSSID/kênh/thời gian, diagnostic JSON, capture/report hashes ở local. Ghi trạng thái riêng cho:

1. Refresh nhận USB đúng; Intel không bị đổi.
2. Start quan sát frame802.11/Radiotap thật, đúng BSSID/kênh, kiểm chứng feature quality/mapping.
3. Stop/giới hạn thời lượng: không child/readers/temp còn sống; kiểm tra mode USB.
4. Rút USB trong lab được phép: lỗi rõ, không fake Normal/hoàn tất, không tác động adapter khác.
5. CPU/RSS/latency/drops với ranh giới thật; counter thiếu ghi chưa đo.
6. Cặp PCAP/AWID cùng-frame và nhãn độc lập trước khi kết luận efficacy. AWID2/WEP không bảo đảm WPA2/WPA3/nhà riêng. [Chuẩn bị dữ liệu](INDEPENDENT_VALIDATION.md)

Các mục vật lý chưa PASS trong audit này. Adapter/driver tương thích không đòi hỏi viết lại hệ thống; khác biệt driver có thể vẫn cần chẩn đoán/sửa bằng chứng cụ thể.
