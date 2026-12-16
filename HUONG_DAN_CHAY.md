# Hướng dẫn chạy WiFi Sentinel AI 0.8.0

Dùng Python 3.13, các thư viện trong `requirements.txt` và hai artifact AWID tin cậy có sẵn. Chạy lệnh từ thư mục chứa `start.bat`. Ứng dụng chỉ mở dịch vụ loopback. Đóng desktop trước khi chạy web với cùng `runtime/`. Lần mở đầu tiên nâng cấp SQLite lên phiên bản 5. Nếu muốn giữ bản sao lưu, sao lưu toàn bộ thư mục dữ liệu khi dịch vụ đã dừng.

## Kali Linux

### Mở đúng bản desktop đã kiểm tra

Từ thư mục gốc chứa `scripts/desktop.py` và `desktop/sample_view.py`, dùng môi trường sẵn có. Bản chỉnh giao diện dựa trên `b9c583d` có mục **Thời gian và lọc trong trang** ở Lịch sử dự đoán và ba thẻ trong Cài đặt. Các sửa đổi hiện nằm trong thư mục làm việc, nên chỉ đối chiếu mã Git chưa đủ. Xem [bảng kiểm và SHA-256](DESKTOP_HANDOVER.md).

Trên Kali đã xác minh trình khởi chạy với kho tạm riêng, cùng dạng lệnh sau. Dùng một tên thư mục mới dưới `work/` nếu cần tách các lần demo.

```bash
.venv/bin/python -B scripts/desktop.py --runtime-dir work/demo-runtime
```

Để mở lịch sử cũ, đóng dịch vụ đang dùng kho đó rồi bỏ đối số `--runtime-dir` nếu dữ liệu nằm ở `runtime/` mặc định. Không chạy hai dịch vụ cùng kho. Vào **Lịch sử dự đoán → Xem theo phiên** hoặc chọn mã phiên trên **Lưu lượng mạng**. Khi mở một tệp mới, kiểm tra nguồn, định dạng và nhánh phân tích trước khi bấm bắt đầu. Chuyển trang Giám sát không khởi động một phiên.

Phím **Ctrl+R** làm mới, **Ctrl+=** và **Ctrl+-** đổi cỡ chữ. Tab và Shift+Tab chuyển tiêu điểm. Enter trên dòng lịch sử mở chi tiết, Esc đóng hộp thoại. Trong Lịch sử dự đoán và Cảnh báo, **Ctrl+F** mở tìm kiếm trong trang đang xem. Ô tìm phía trên tra toàn bộ kho theo bộ lọc.

Trong **Cài đặt**, chọn **Giao diện và xử lý AI**, **Quy tắc mạng** hoặc **Tài nguyên và chẩn đoán**. Nút lưu và hủy hiện khi chỉnh nhóm tương ứng. Bấm **Xem trước** để thử chủ đề và cỡ chữ trước khi lưu. Lưu cấu hình xử lý sau khi tác vụ đã kết thúc.

Với môi trường mới, tạo môi trường ảo theo mục [Linux trong README](README.md#linux). Xác nhận TShark đọc được và kiểm tra Dumpcap nếu cần Live. Đọc tệp ngoại tuyến không cần quyền thu trực tiếp.

```bash
.venv/bin/python -m pip check
tshark -v
dumpcap -v
.venv/bin/python -B scripts/desktop.py
```

Để mở web sau khi đóng desktop, chạy `.venv/bin/python -B scripts/serve.py --open-browser`. Có thể thêm `--runtime-dir work/demo-runtime` vào lệnh khởi chạy để tách dữ liệu demo khỏi lịch sử thật. Dùng tài khoản thường. Chỉ cần helper Polkit khi chủ động chuyển chế độ USB được cấp phép. Không đổi chế độ để đọc tệp hoặc phân tích Managed.

## Windows

Lần kiểm thử này chỉ đối chiếu mã `start.bat`. Chưa chạy trên Windows hay kiểm tra ổ D:. Trong PowerShell, có thể dùng `.\start.bat --runtime-dir .\work\demo-runtime` từ thư mục dự án trên ổ đã quy định. Trình khởi chạy chuyển đối số cho `scripts/desktop.py`. Không tự chuyển dữ liệu khi thiếu ổ lưu trữ.

Cài Wireshark với TShark để đọc capture. Cần thêm Dumpcap và Npcap cho Live. Chỉ chọn adapter được Dumpcap liệt kê. Kiểm tra thông báo driver, quyền và kiểu liên kết trên chính máy chạy. Bản này chưa được nghiệm thu với Npcap hay adapter thật trên Windows. Cơ chế nhận khóa TK tạm chỉ hỗ trợ Linux.

### Chạy hằng ngày

Mở PowerShell, `cd` vào thư mục project (thư mục chứa `start.bat`), rồi chạy:

```powershell
.\start.bat
```

Lệnh trên mở cửa sổ desktop Qt và tự chọn cổng nội bộ. Đóng cửa sổ để dừng dịch vụ. Nếu đã cài bản web trước đây, cập nhật thư viện bằng `.\.venv\Scripts\python.exe -m pip install -r requirements.txt` để bổ sung PySide6.

Để dùng giao diện web và kiểm tra API theo các mục dưới đây, đóng desktop rồi chạy lệnh sau.

```powershell
.\.venv\Scripts\python.exe -B scripts\serve.py --open-browser
```

Trình duyệt mở http://127.0.0.1:8000/ khi backend sẵn sàng. Giữ cửa sổ PowerShell trong lúc sử dụng. Nếu cổng 8000 đang bận, thêm `--port 8001` vào cuối lệnh. Không chạy hai phiên dùng chung thư mục `runtime/`.

### Kiểm tra dịch vụ

Trong cửa sổ PowerShell thứ hai (đổi cổng nếu cần):

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/health
Invoke-RestMethod http://127.0.0.1:8000/api/model/info
Invoke-RestMethod http://127.0.0.1:8000/api/playbooks
Invoke-RestMethod http://127.0.0.1:8000/api/network/model
```

Kết quả health cần có `status: ok` và `model_loaded: true`.

## Đánh giá mô hình khi có tập giữ lại

Chạy độc lập, không cần mở web. Lệnh này không train lại, không tải dữ liệu, không bắt traffic:

```powershell
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py
```

In ra accuracy, macro/weighted F1, balanced accuracy, ECE, precision/recall/F1 từng lớp,
đường đánh đổi theo ngưỡng và độ bền khi thiếu đặc trưng. Kết quả JSON đầy đủ ghi vào
`work/evaluation.json`.

Tùy chọn:

```powershell
# Đánh giá toàn bộ tập test
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py --sample 0

# Mẫu nhỏ để thử nhanh
.\.venv\Scripts\python.exe -B scripts\evaluate_model.py --sample 20000
```

Cùng báo cáo này cũng xem được trên giao diện tại trang **Mô hình AI** (có cache, nên lần
mở thứ hai tức thì).

## Xem giải thích TreeSHAP

1. Mở **Phân tích tệp**, chọn CSV AWID 2 hoặc bản ghi 802.11, xem tương thích rồi bấm **Bắt đầu phân tích**.
2. Chờ phiên chuyển sang **Hoàn tất**.
3. Cuộn xuống panel **"Vì sao AI kết luận như vậy?"**.

Panel hiển thị tối đa 24 gói tin bất thường thật của phiên (score ≥ 0.80), mỗi gói có:
phương trình `margin = giá trị nền + Σ đóng góp = margin`, biểu đồ thanh có dấu, bảng 8 đặc
trưng đóng góp mạnh nhất và bảng tổng theo nhóm đặc trưng.

Lưu ý khi đọc:
- Đơn vị là **log-odds margin**, không phải xác suất.
- Bảng 8 đặc trưng là tập con của 75, nên tổng của nó nhỏ hơn Σ đóng góp. Muốn tự kiểm tra
  đẳng thức, dùng bảng "Theo nhóm đặc trưng" vì 8 nhóm phủ đủ 75 đặc trưng.
- Nếu file không có gói nào đạt ngưỡng, panel ghi rõ "Chưa có giải thích" thay vì tạo mẫu giả.

Có thể lấy cùng dữ liệu qua API:

```powershell
$id = (Invoke-RestMethod "http://127.0.0.1:8000/api/analysis/jobs?limit=1").items[0].id
Invoke-RestMethod "http://127.0.0.1:8000/api/analysis/jobs/$id/explanations"
```

## Dừng

Nếu đang chạy Live/Replay, nhấn **Stop** trên web và chờ trạng thái inactive. Sau đó nhấn
`Ctrl+C` trong cửa sổ server và chờ shutdown hoàn tất trước khi chạy lại.

## Cài môi trường Windows khi chưa có `.venv`

Chỉ làm bước này khi chưa có thư mục `.venv`. Không sao chép `.venv` từ máy khác.

Cách 1 — dùng `uv` (nếu đã cài):

```powershell
uv venv --python 3.13 .venv
uv pip install --python .venv/Scripts/python.exe -r requirements.txt
uv pip check --python .venv/Scripts/python.exe
.\start.bat
```

Cách 2 — dùng Python chuẩn:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\start.bat
```

Các lệnh cài cần Internet. `requirements.txt` dùng khoảng phiên bản nên lần cài sau có thể nhận
phiên bản thư viện khác. Nếu thiếu model, khôi phục 2 file trong `saved_models/`; không train
lại để thay thế.

## Dữ liệu dùng để đánh giá

`scripts/evaluate_model.py` và trang **Mô hình AI** đọc tập test đã tiền xử lý trong
`saved_models/preprocessed_data.joblib` (sinh ra từ `data/AWID-CLS-R-Tst.csv`). Nếu thiếu cache
này, script báo lỗi rõ ràng thay vì thay bằng dữ liệu tổng hợp.

Muốn tạo lại cache từ CSV (chỉ ghi cache, **không** đụng tới model):

```powershell
.\.venv\Scripts\python.exe -B -c "import sys; sys.path.insert(0,'.'); from file_manager import prepare_awid_dataset, load_and_preprocess_data; assert prepare_awid_dataset(download=False); load_and_preprocess_data(use_cache=True); print('cache ready')"
```

Lệnh này cần `data/AWID-CLS-R-Trn.csv` và `data/AWID-CLS-R-Tst.csv` và mất vài phút.

> **Không dùng `main.py` hoặc `main.py --eval-only`.** Luồng đó gọi `evaluate_and_save()`, tức là
> ghi đè `wifi_ids_lgbm.pkl` và `model_features.pkl`, đồng thời cần `matplotlib`/`seaborn` không
> có trong `requirements.txt`. Model trong `saved_models/` là artifact tin cậy và phải giữ nguyên.


## Phân tích và xuất lại

Chọn hoặc kéo thả tệp, đọc trạng thái, số mẫu đã kiểm tra và bảng **Bảng đặc trưng**. Bấm **Bắt đầu phân tích** khi nút khả dụng. Nếu nhiều tệp được chọn, mỗi tệp tạo một phiên riêng. Nếu một tệp có lỗi, xem lý do trong bộ chọn tệp. Nút bắt đầu cho biết số tệp hợp lệ có thể chạy riêng. **Hủy tác vụ** trong lúc kiểm tra sẽ bỏ bản tạm. Tệp gốc vẫn còn trên máy.

Giới hạn CSV mặc định là 384 MiB mỗi tệp. Muốn thay đổi, đặt biến môi trường trước khi mở ứng dụng, chẳng hạn `export WIFI_SENTINEL_CSV_MIB=400` trên Kali hoặc `$env:WIFI_SENTINEL_CSV_MIB = '400'` trên PowerShell. Phạm vi là 1–512 MiB. Kiểm tra mức thực tế trong **Cài đặt**. [Quy tắc nhập tệp](FILE_ANALYSIS.md) giải thích trường thiếu, nhãn, lỗi cấu trúc và phạm vi kết quả.

1. Mở **Phân tích tệp**, chọn PCAP, PCAPNG hoặc CSV tương thích. Để tự nhận diện nếu chưa biết kiểu liên kết. Khi dùng TK thử nghiệm trên Linux, chọn đúng một capture, nhập BSSID và MAC thiết bị được phép rồi xác nhận. Không đưa khóa vào dòng lệnh.
2. Mở **Lưu lượng mạng** để xem gói, luồng, DNS, thiết bị và bằng chứng. Trong **Cài đặt**, chỉ khai báo mạng nội bộ, gateway và DNS tin cậy khi biết rõ. Thay đổi áp dụng cho phiên sau.
3. Chọn phiên đã hoàn tất ở **Báo cáo**. Dùng **CSV dữ liệu phân tích** để xuất lại 75 đặc trưng AWID. Tải tệp rồi mở nguyên trạng trong **Phân tích tệp**. Dùng **CSV báo cáo**, PDF hoặc Excel để trình bày kết quả.
4. Trong **Giám sát mạng** trên Kali, đọc danh sách thiết bị, chọn USB Wi-Fi và mạng được phép giám sát. Bấm **Chuyển sang Monitor** nếu cần. Có thể nhập BSSID thủ công nếu USB đã ở Monitor. Xác nhận quyền và bấm **Bắt đầu giám sát**. Không cần kết nối Wi-Fi hay nhập mật khẩu. Phiên Live chờ cả khi chưa có gói và tiếp tục đến khi bạn bấm nút đỏ **Dừng giám sát**. Trên desktop, nút nằm ở đầu trang và luôn hiện khi cuộn. Trên web, nút nằm ở góc dưới bên phải.

   Khi bật lưu PCAP, Sentinel ghi các gói đầu tiên vừa giới hạn tệp (mặc định 64 MiB) và thông báo khi tệp đầy. Phiên vẫn phân tích các gói tiếp theo. Số liệu tổng hợp bao quát các gói đã xử lý. Lịch sử chi tiết và tệp CSV đặc trưng của phiên liên tục chỉ gồm phần được lưu.
5. Mở **Xem gói, luồng và DNS**. Sentinel tự phân tích TCP/IP và DNS khi đọc được gói IP. Khung được mã hóa có thể che nội dung. Không thấy gói IP hoặc cảnh báo chưa đủ để kết luận mạng an toàn. Để thử nghiệm không cần thiết bị, xem [DEMO_GUIDE.md](DEMO_GUIDE.md).
