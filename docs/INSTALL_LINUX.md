# Cài đặt và khởi động trên Linux

Linux là nền tảng tương thích bổ sung của project Windows-first. Hướng dẫn này dựa trên cấu trúc mã nguồn hiện tại; **chưa có kết quả kiểm thử trực tiếp trên máy Linux**. Khả năng khởi động, nạp model, xuất PDF và thu Live cần được kiểm tra trên máy đích.

## Chuẩn bị

- Git và Python 3.13 có module `venv`/pip. Python 3.13 là phiên bản môi trường Windows đã kiểm thử, không phải một xác nhận tương thích Linux.
- Tạo `.venv` mới tại máy Linux, không chép môi trường Windows sang.
- Giữ hai artifact tin cậy `saved_models/wifi_ids_lgbm.pkl` và `saved_models/model_features.pkl`. Không train lại để thay model hoặc sửa artifact khi gặp lỗi môi trường.
- Không cần GPU, Node.js, Docker, VMware, Kali Linux hoặc API key dịch vụ AI để khởi động backend/dashboard.

## Lấy đúng nhánh và chạy ứng dụng

```bash
git clone --branch feature/wifi-sentinel-dashboard --single-branch https://github.com/luaniikvi/AnToanMangKhongDay.git
cd AnToanMangKhongDay

mkdir -p work/server-temp work/pip-cache
export TMPDIR="$PWD/work/server-temp"
export PIP_CACHE_DIR="$PWD/work/pip-cache"
export PYTHONDONTWRITEBYTECODE=1

python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pip check
.venv/bin/python -B scripts/serve.py
```

Nếu đã có bản clone, dùng `git fetch origin` và `git switch feature/wifi-sentinel-dashboard` để chọn nhánh ứng dụng; giữ các thay đổi local trước khi chuyển nhánh. Bản ứng dụng hiện chưa merge vào `main`.

Mở **http://127.0.0.1:8000/** trên chính máy Linux. `start.bat` là launcher Windows; Linux chạy `scripts/serve.py`. Backend phục vụ cả API và giao diện, không cần build frontend. Không chạy hai server trên cùng runtime. Dừng phiên Live/Replay trước rồi dùng **Ctrl+C** để tắt server.

## Kiểm tra trên máy đích

1. Mở `/api/health` và xác nhận backend/model sẵn sàng.
2. Mở Dashboard, AI Model Insights và Settings; kiểm tra 75 đặc trưng của model.
3. Dùng file CSV tương thích có sẵn để kiểm tra Offline nếu có dữ liệu. Không coi fixture là bằng chứng độ chính xác.
4. Chỉ kiểm tra PCAP/Replay sau khi TShark được tìm thấy và schema/field probe tương thích.
5. Chỉ Start Live trên mạng được cấp phép sau khi đã chuẩn bị đúng thiết bị, BSSID, kênh và quyền thu. Không dùng thành công Offline/Replay để xác nhận Live.

## TShark, Dumpcap và Live

Cài hoặc sử dụng TShark/Dumpcap có sẵn theo bản phân phối Linux. Npcap không dùng trên Linux. Có thể kiểm tra executable mà không thu gói:

```bash
command -v tshark
command -v dumpcap
tshark --version
dumpcap --version
```

Project đã kiểm thử TShark 5.0.0 trên Windows. Phiên bản có sẵn trong kho Linux có thể khác; ứng dụng phải kiểm tra trường dữ liệu trước khi phân tích. Không coi mọi phiên bản đều đã tương thích. Nếu binary không nằm trong PATH, truyền đường dẫn thực tế bằng `--tshark`, ví dụ khi executable thực sự tồn tại tại đó:

```bash
.venv/bin/python -B scripts/serve.py --tshark /usr/bin/tshark
```

Live yêu cầu quyền thu của Dumpcap, card/driver hỗ trợ monitor mode và đúng kênh mạng được phép. Thiết lập quyền/capture theo hướng dẫn của bản phân phối; **không chạy toàn bộ backend bằng sudo**. Cấu hình hoặc thay driver là thao tác hệ thống riêng. Hướng dẫn chính thức: [Wireshark Capture Setup](https://wiki.wireshark.org/CaptureSetup).

### Trạng thái thử nghiệm AR9271 ngày 12/12/2026

AR9271 dùng driver `ath9k_htc` trên Linux và chỉ hỗ trợ 2,4 GHz. Chưa có kết quả chạy ứng dụng với thiết bị này trên Linux. Trước khi thử Live, kiểm tra quyền Dumpcap, chọn đúng USB và xác định BSSID cùng kênh của mạng 2,4 GHz được phép giám sát. Chỉ bấm **Start** khi đã có quyền thu. Cần xác nhận ứng dụng giải mã được khung 802.11 thật và kiểm tra trạng thái adapter sau **Stop**. Việc thấy tên USB trong danh sách chưa đủ để kết luận Live hoạt động.

### Giới hạn hiện tại

- Tự đọc tên mạng/BSSID dùng Windows Native Wi-Fi API; Linux trả `unsupported_platform`. Nhập BSSID trong phần tùy chỉnh thủ công của Live.
- Nhận diện interface dựa trên Dumpcap; chẩn đoán monitor mode/kênh và tự khôi phục trên Linux chưa được nghiệm thu. Kiểm tra adapter sau Stop, không tự coi đã khôi phục.
- Ô tần số chỉ đối chiếu frame quan sát, không tự đặt hoặc đảo kênh. Không tự thêm giá trị cho đặc trưng thiếu.
- PCAP cần 802.11/Radiotap tương thích, không thay bằng Ethernet/IP. Model vẫn là AWID 2 với 75 đặc trưng.
- PDF cần ReportLab và cặp font DejaVuSans tại đường dẫn Linux mà ứng dụng hỗ trợ; xem capability Reports. CSV vẫn là lựa chọn khi PDF chưa sẵn sàng.

Nếu cài dependency hoặc import LightGBM gặp lỗi thư viện hệ thống, giữ nguyên artifact và kiểm tra wheel/OpenMP phù hợp với bản phân phối/kiến trúc máy; không giải quyết bằng train lại hoặc bỏ kiểm tra phiên bản. Xem [giới hạn chung](LIMITATIONS.md) và [hướng dẫn dữ liệu độc lập](INDEPENDENT_VALIDATION.md).
