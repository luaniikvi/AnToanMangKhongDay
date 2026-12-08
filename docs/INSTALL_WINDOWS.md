# Cài đặt và khởi động Windows

## Lần cài trên máy hiện tại — 2026-12-07

Theo lựa chọn của người dùng, `.venv`, `work/` (temp/cache) và `runtime/` nằm ngay trong project trên ổ C:. Đã cài dependency bằng Python 3.13.7, `pip check` thành công và chạy `start.bat` tại `http://127.0.0.1:8000/`. Những đường dẫn D: và kết quả phần cứng bên dưới thuộc máy/lần kiểm thử trước; không cần tạo ổ D: để dùng launcher trên máy hiện tại.

Chẩn đoán chỉ đọc hiện tại: TShark **4.6.0**, Npcap chạy nhưng `Dot11Support=false`. Mapping PCAP chỉ chấp nhận TShark 5.0.x; PCAP/Replay/Live chưa dùng được với cấu hình này. Dashboard, model và API đã được kiểm tra; không tự cài/nâng Wireshark, đổi Npcap/driver hoặc bắt gói. Kết quả chi tiết mới nhất trong [PROGRESS.md](../PROGRESS.md).

## Tham chiếu môi trường kiểm thử trước

Cập nhật Final Audit: Npcap1.90 chạy và raw802.11 bật; AX201 vẫn báo managed-only. Hướng dẫn USB mới ở [LIVE_MONITORING_GUIDE](LIVE_MONITORING_GUIDE.md), trạng thái ở [FINAL_AUDIT](../FINAL_AUDIT.md). Audit không cài/sửa driver.

Bản project trên máy này đã có `.venv` ở D:, model gốc và TShark/Dumpcap 5.0.0 tại `D:\Wireshark`. Không cần cài lại môi trường, chuyển base Python khỏi C:, GPU, Node.js, Docker, Kali hoặc VMware.

## Dùng bản hiện tại

1. Giữ cấu trúc thư mục project, `.venv`, `saved_models` và `backend`. Làm việc tại root, không mở bản trùng `AnToanMangKhongDay-main/` bên trong.
2. Double-click `start.bat`. Giữ cửa sổ server mở. Trình duyệt mở sau khi chính backend này khởi động thành công.
3. Mở `http://127.0.0.1:8000/` nếu trình duyệt không tự mở. Chỉ phục vụ loopback; không đổi thành `0.0.0.0` hoặc đưa trực tiếp ra Internet.
4. Ctrl+C trong cửa sổ server để dừng; nếu đang có Live/Replay, nhấn Stop trên giao diện và chờ inactive trước. Không tắt bằng Task Manager khi còn ghi dữ liệu. Windows có thể hỏi `Terminate batch job (Y/N)?` sau Ctrl+C; nhấn Y để kết thúc wrapper. Trong PTY kiểm thử, wrapper trả exit 1 do ngắt bàn phím dù đã có log `Application shutdown complete`; không coi đó là zero-exit shutdown.

Từ PowerShell, có thể chạy ở thư mục khác:

```powershell
& 'D:\AnToanMangKhongDay-main\start.bat' --no-browser --port 8001
```

Không chạy hai server trên cùng runtime. Nếu cổng bận, dừng phiên của chính mình hoặc chọn cổng khác; không kết thúc tiến trình lạ. Muốn thử nghiệm cách ly:

```powershell
& 'D:\AnToanMangKhongDay-main\start.bat' --runtime-dir 'D:\AnToanMangKhongDay-main\work\demo-runtime'
```

Launcher không tự cài dependency hay nâng quyền. TEMP/TMP/pip cache được đặt trong `work/` ở D:, tắt ghi bytecode; model nạp một lần/process, hai luồng inference, một Uvicorn worker, không reload.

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

SQLite + WAL/SHM mục tiêu tối đa 200 MiB; capture 500 MiB; report 100 MiB. Giới hạn file mặc định: CSV 32 MiB, capture 64 MiB. File AWID Test lớn nên dùng CLI chunked ở hướng dẫn kiểm thử, không tăng giới hạn web tùy tiện. Project là bản giải nén không có `.git`; không có commit/release đã được tạo.
