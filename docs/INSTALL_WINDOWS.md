# Cài đặt và khởi động Windows

## Mở bản ZIP trên Windows 64-bit

1. Lấy `dist\Windows-x64\WiFi-Sentinel-AI-Windows-x64.zip` và giải nén toàn bộ vào thư mục có quyền ghi.
2. Mở thư mục **WiFi Sentinel AI** và nhấp đúp **WiFi Sentinel AI.exe**. Giữ nguyên thư mục `_internal` bên cạnh file này. Không cần cài Python.
3. Chờ **AI sẵn sàng**, chọn **Thử với file mẫu** rồi **Bắt đầu phân tích**. Xem [hướng dẫn bản ZIP](WINDOWS_PORTABLE.txt) để tạo lối tắt hoặc đọc PCAP.

Khi chia sẻ, gửi ZIP gốc để tránh kèm lịch sử và báo cáo của bạn. Bản này chưa ký số. Các bước dùng `.venv` dưới đây chỉ dành cho bản mã nguồn.

Cập nhật Final Audit: Npcap1.90 chạy và raw802.11 bật; AX201 vẫn báo managed-only. Hướng dẫn USB mới ở [LIVE_MONITORING_GUIDE](LIVE_MONITORING_GUIDE.md), trạng thái ở [FINAL_AUDIT](../FINAL_AUDIT.md). Audit không cài/sửa driver.

Bản project trên máy này đã có `.venv` ở D:, model gốc và TShark/Dumpcap 5.0.0 tại `D:\Wireshark`. Không cần cài lại môi trường, chuyển base Python khỏi C:, GPU, Node.js, Docker, Kali hoặc VMware.

## Dùng bản hiện tại

1. Giữ cấu trúc thư mục project, `.venv`, `saved_models` và `backend`. Làm việc tại root, không mở bản trùng `AnToanMangKhongDay-main/` bên trong.
2. Nhấp đúp biểu tượng chiếc khiên **WiFi Sentinel AI** trên Desktop. Ứng dụng dùng PySide6, nạp mô hình trên máy và không tự mở trình duyệt hay thu gói. Bạn vẫn có thể chạy `start.bat` trong thư mục dự án.
3. Chọn **Phân tích file** để chọn/kéo thả CSV/PCAP/PCAPNG. Vào **Cài đặt → Giao diện** để chỉnh chữ hoặc dùng Ctrl+±; xem [hướng dẫn desktop](DESKTOP_GUIDE.md). Dịch vụ nằm trên loopback với cổng riêng cho cửa sổ.
4. Đóng cửa sổ để dừng dịch vụ. Nếu còn tác vụ, ứng dụng hỏi có dừng và đóng hay không; chờ dọn tài nguyên hoàn tất. Không tắt bằng Task Manager khi còn ghi dữ liệu.

Nếu chưa có biểu tượng, mở PowerShell tại thư mục gốc dự án và chạy lệnh sau một lần. Lối tắt trỏ đến `.venv` và mã nguồn trên D:, nên cần giữ nguyên thư mục dự án.

```powershell
.\scripts\create_desktop_shortcut.ps1
```

Từ PowerShell, có thể chạy ở thư mục khác:

```powershell
& 'D:\AnToanMangKhongDay-main\start.bat' --no-browser --port 8001
```

Không chạy hai server trên cùng runtime. Nếu cổng bận, dừng phiên của chính mình hoặc chọn cổng khác; không kết thúc tiến trình lạ. Muốn thử nghiệm cách ly:

```powershell
& 'D:\AnToanMangKhongDay-main\start.bat' --runtime-dir 'D:\AnToanMangKhongDay-main\work\demo-runtime'
```

Launcher không tự cài dependency hay nâng quyền. TEMP/TMP/pip cache được đặt trong `work/` ở D:, tắt ghi bytecode; model nạp một lần/process, hai luồng inference, một Uvicorn worker, không reload.

Bản thiết kế SOC đã bổ sung `PySide6-Essentials` và `shiboken6` 6.12.1 vào `.venv` hiện có trên D:. Hai wheel tải khoảng83,2MB; không cần Qt Addons/WebEngine hoặc bộ build. Không chạy lại pip nếu ứng dụng đã mở bình thường. Giao diện lưu theme/cỡ chữ và cấu hình hộp file trong runtime được chọn trên D:. Python nền sẵn có tại C: vẫn được dùng, không chuyển hoặc cài lại Python.

## Khi chuyển sang máy khác hoặc mất môi trường

Chỉ thực hiện phần này khi cần tạo môi trường mới. Không sao chép `.venv` sang máy khác vì đường dẫn/base Python có thể khác. Cần Python tương thích artifact; môi trường đã kiểm thử dùng Python 3.13 và phiên bản thư viện trong `requirements-lock.txt`.

```powershell
cd D:\AnToanMangKhongDay-main
$env:TEMP = "$PWD\work\install-temp"
$env:TMP = $env:TEMP
$env:PIP_CACHE_DIR = "$PWD\work\pip-cache"
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
```

Lệnh pip trên dành cho **cài mới chủ động**, không chạy trong quy trình sử dụng thường ngày. Không cài `requirements-dev.txt` nếu chỉ dùng ứng dụng. Không cần dataset để mở dashboard/inference; cần file tương thích của mình để phân tích. Không chạy `main.py` mặc định hoặc `--eval-only`: quy trình cũ có thể train/ghi artifact.

## Capture tools và phần cứng

CSV dùng được khi không có capture tools. PCAP/PCAPNG và Replay cần bản TShark tương thích mapping (hiện kiểm thử 5.0.x). Có thể chỉ đường dẫn sẵn có:

```powershell
.\start.bat --tshark 'D:\Wireshark\tshark.exe'
```

Live cần cả Dumpcap và Npcap/driver/card thực sự hỗ trợ raw 802.11/monitor mode. Chạy chẩn đoán **chỉ đọc**:

```powershell
.\.venv\Scripts\python.exe -B scripts\diagnose_capture.py --interface-description 'Wi-Fi 2' --output work\my-hardware.json
```

Trên máy kiểm thử hiện tại: Npcap đang chạy, raw802.11 bật; driver AX201 chỉ công bố managed mode. Cài/cấu hình Npcap hay đổi driver là bước hệ thống riêng, **không thuộc Final Audit**. Sau này có thể chọn adapter/driver phù hợp hoặc Linux tương thích; vẫn phải xác minh frame thật. Không nâng quyền toàn bộ web app hoặc coi Ethernet là Wi-Fi.

## Lỗi thường gặp

| Thông báo | Xử lý |
|---|---|
| Thiếu `.venv` | Dùng đúng root; chỉ tạo môi trường nếu thực sự thiếu |
| Thiếu model/hash khác | Khôi phục hai artifact gốc đáng tin cậy, không train để thay |
| Runtime đang được dùng | Dừng phiên của mình; không xóa lock để chạy song song |
| Wrong link type | Dùng capture 802.11/Radiotap tương thích; không đổi đuôi Ethernet |
| Không có traffic / wrong channel | Đọc bằng chứng, kiểm tra kênh/BSSID/quyền riêng; không đoán driver hỏng |
| Quota đầy | Xem Settings; quản lý report/source/phiên qua UI sau khi sao lưu cần thiết |
| PDF chưa sẵn sàng | Xem capability Reports; CSV vẫn dùng được. PDF cần ReportLab và font Unicode sẵn có |
| Backend mất kết nối | Xem cửa sổ server và URL/cổng; UI giữ thông báo dữ liệu có thể cũ |

SQLite + WAL/SHM mục tiêu tối đa 200 MiB; capture 500 MiB; report 100 MiB. Giới hạn file mặc định: CSV 32 MiB, capture 64 MiB. File AWID Test lớn nên dùng CLI chunked ở hướng dẫn kiểm thử, không tăng giới hạn web tùy tiện. Lịch sử Git đã được khởi tạo trong công việc được cho phép ngày07/12; đợt thiết kế giao diện này không thực hiện commit/push/release hay truy cập GitHub.
