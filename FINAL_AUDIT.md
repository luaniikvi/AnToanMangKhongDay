# FINAL AUDIT & ACCEPTANCE TESTING — WiFi Sentinel AI

Ngày bàn giao: **05/12/2026, Asia/Saigon**. Đây là audit sau Phase1–7, không xây lại ứng dụng.

**Evidence local sau thu gọn 07/12/2026:** ghi chép trước đây đặt các file `work/...` trong `work/evidence.zip`, với đường dẫn tương đối từ `work/`. ZIP này không thuộc repo và không hiện có trong lần kiểm tra 08/12/2026; người clone không cần nó để chạy ứng dụng. Kết quả audit bên dưới vẫn là kết quả lịch sử ngày 05/12/2026. Danh sách hướng dẫn cuối báo cáo đã được cập nhật sang các tài liệu còn giữ sau khi thu gọn repo.

## 1. Tổng quan

Đã kiểm tra/sửa các lỗi có bằng chứng và hoàn thiện hồ sơ. **Sẵn sàng bàn giao phần mềm trong phạm vi đã kiểm thử; chưa nghiệm thu đầy đủ traffic thật/physical Live hoặc mọi mục wishlist.** Bản giải nén không có.git, không có git-status/commit/push mới. Không training, ghi đè model, download dataset, cài dependency nặng hoặc thay driver/Registry/mạng. Nested duplicate được giữ nguyên.

## 2. Kiến trúc cuối cùng

Windows/local-first: Python/FastAPI/Uvicorn/Pydantic, sqlite3 chuẩn, WS hints+REST, HTML/CSS/vanillaJS/local Chart.js. Một worker/một shared engine, hai inference threads, không GPU/cloud bắt buộc. CSV chunks; PCAP802.11 qua TShark; Live Dumpcap complete-record queue/batch PCAP tạm/TShark/AWID75; cùng preprocessing/model/policy → SQLite → dashboard/report. Các mode giữ provenance riêng. Không React/Node/Docker/Redis/ORM/framework build mới.

## 3. Môi trường và evidence

- Python: `3.13.17 (tags/v3.13.17:64e080d, Oct 21 2026, 14:08:53) [MSC v.1944 64 bit (AMD64)]`; môi trường D:.venv sẵn có. OS `Windows-11-10.0.26300-SP0`; 12 logical CPUs, RAM vật lý 7,896.49 MiB.
- TShark/Dumpcap5.0.0 tại D:/Wireshark; Dumpcap runtime xác nhận Npcap1.90/libpcap1.10.7 (DLL version1.10.7 không được nhầm là phiên bản Npcap).
- Không cài/gỡ dependency. pip check không broken requirements; phiên bản actual trong work/audit_environment.json. Không coi snapshot OSV Phase7 là security certification hiện tại.
- Evidence dưới work/audit_*: baseline/repro/targeted/final XML, before/after/env, hardware, AI/mapping, UI snapshot/checks, PDF render, launcher, resources, cleanup, criteria/changed-files. Runtime kiểm thử cách ly, default runtime không có dữ liệu CONTRACT.

## 4. Chức năng và phạm vi

Inference, AWID CSV/PCAP/PCAPNG, Live software path, timestamped-capture Replay, tám trang SOC UI, policy events/review/history, model insights, CSV/PDF per-job và Settings hiện có. Unsupported items được nêu ở C17/C18/C20/C21/C27/C29/C33, không tạo nút giả hay gắn PASS. [LIMITATIONS](docs/LIMITATIONS.md)

## 5. Kết quả kiểm thử từng chức năng

**Pytest: 276 cases = 274 PASS, 0 FAIL, 0 ERROR, 2 skipped/data-blocked; 118.60s**, warnings-as-errors. Hai skips yêu cầu WIFI_SENTINEL_TEST_CSV/PCAP chưa có. Không có test physical Live thành công.

**Ma trận nghiệm thu riêng:34 criteria =19 PASS,0 FAIL,6 BLOCKED BY TEST DATA,2 BLOCKED BY HARDWARE,7 NOT TESTED.** Không cộng hai mẫu số. PASS có executed evidence, không chỉ đọc source; controlled fixture PASS không mở real-data/hardware gate.

| ID | Tiêu chí | Trạng thái | Evidence/phạm vi/lý do |
|---|---|---|---|
| C01 | Startup/loopback/duplicate port | **PASS** | start.bat thật; lỗi10048 ở lần trùng, server gốc vẫn health ok; audit_launcher_checks.json |
| C02 | Artifact/model75/classes/250 rounds/1000 trees | **PASS** | Model thật và training_meta đối chiếu; audit_ai_mapping.json, test_final_audit.py |
| C03 | Order/preprocess/missing/single/batch/legacy parity | **PASS** | Executed inference regression; đúng hợp đồng/class map, không phải efficacy bốn lớp |
| C04 | Mapping schema/type/conversion contract | **PASS** | TShark5.0.0 thật;75 required fields;6/6 cached primary-source hashes; tests Phase2 |
| C05 | Same-frame real PCAP/AWID mapping parity | **BLOCKED BY TEST DATA** | Thiếu cặp tham chiếu cùng frame/thứ tự |
| C06 | AWID Test accuracy/precision/recall/F1/CM/FPR/FNR | **BLOCKED BY TEST DATA** | audit_awid_test_evaluation.json: not_run/input_unavailable/metrics=null |
| C07 | Independent efficacy/false alarms/misses | **BLOCKED BY TEST DATA** | Nhóm chưa cung cấp independent labeled input |
| C08 | CSV software contracts/upload/chunk/error/cancel | **PASS** | Tests Phase2/3/7; browser5000 rows completed và cancel512 rows/0 detail |
| C09 | CSV thực nghiệm thu | **BLOCKED BY TEST DATA** | Không có CSV traffic thật phù hợp trong project; không dùng fixture/train làm independent |
| C10 | PCAP/PCAPNG software extraction/error/quotas | **PASS** | Actual TShark trên controlled bytes, Ethernet/truncation/ambiguous refusals; tests/HTTP/UI |
| C11 | PCAP/PCAPNG traffic thật | **BLOCKED BY TEST DATA** | Không có capture thật phù hợp để nghiệm thu thực tế |
| C12 | Current hardware read-only diagnostics/Refresh | **PASS** | 8 interfaces, Npcap1.90/raw enabled; managed-only blocker đúng; UI refresh giữ lựa chọn/reprobe |
| C13 | Live lifecycle/queue/scope/USB error/restore software | **PASS** | Controlled process/driver doubles: no physical adapter changes;9 new audit cases + existing tests |
| C14 | Physical Live Start/Stop/USB unplug/restore | **BLOCKED BY HARDWARE** | AX201 current driver báo managed; chưa có USB phù hợp; không Start vật lý |
| C15 | Replay PCAP/PCAPNG software | **PASS** | Actual model/TShark; UI Stop120 frames/invalidated24 samples, complete300/valid60;3 probe cycles |
| C16 | Replay genuine recorded traffic | **BLOCKED BY TEST DATA** | Chưa có real recorded source phù hợp; CONTRACT replay không thay thế |
| C17 | CSV Replay | **NOT TESTED** | Chưa triển khai; CSV chỉ Offline; không bịa clock/nhịp |
| C18 | Replay Pause/Resume | **NOT TESTED** | Chưa triển khai; Start/Stop/speed đã kiểm tra riêng |
| C19 | Fixed-window/dedup/severity/evidence/lifecycle | **PASS** | Policy tests Phase6 + actual model output contracts/API/UI; không xác nhận attack |
| C20 | Sliding time window | **NOT TESTED** | Policy hiện là fixed10s/100rows, không sliding |
| C21 | Editable policy cooldown/thresholds | **NOT TESTED** | Không có điều khiển riêng; episode gap30s/300rows và policy constants được công bố |
| C22 | Database/history/search/filter/pagination | **PASS** | SQLite migration/retention/quota/rollback tests + UI1-50→51-60/60 |
| C23 | API/WebSocket/errors/retry/reconnect | **PASS** | Executed tests; same browser tab recovered backend+WS after stop/restart |
| C24 | Eight-page UI/charts/provenance/responsive | **PASS** | Isolated browser matrix; real API values on CONTRACT; desktop1265/mobile375 widths, no normal-operation console error |
| C25 | Model Insights/metadata/historical visuals | **PASS** | Actual metadata/75 mapping/search/old labeled metrics/plots; no new accuracy claim |
| C26 | Per-job CSV/PDF reports | **PASS** | UI download CSV6514 bytes/1 event; PDF84730 bytes/2 rendered+inspected pages; tests formula/quota/scope |
| C27 | Global report date-range selection | **NOT TESTED** | Chưa triển khai; report theo completed job, History có time filter riêng |
| C28 | Existing Settings save/validation/theme/limits | **PASS** | API tests; browser Save/Discard/Reload, threshold1.2 blocked, Dark/Light; caps chỉ đọc |
| C29 | Editable capture/storage caps in Settings | **NOT TESTED** | Chưa có; capture form có BSSID/duration/frequency riêng, storage limits chỉ đọc |
| C30 | Local security validation/headers/XSS/paths/processes | **PASS** | Executed API contracts + stored XSS note remained text/0 injected img; không phải full pentest |
| C31 | Bounded-workload resource/latency targets | **PASS** | audit_resources.json executed; scope37s CONTRACT, observed RSS<1GiB/disk<3GiB |
| C32 | Physical Live performance/radio latency/kernel drops | **BLOCKED BY HARDWARE** | Không có capture path thật được xác minh; kernel drops=null |
| C33 | Many-hour leak/stress/browser-memory acceptance | **NOT TESTED** | Probe ngắn/3 cycles/5s idle; chưa test nhiều giờ hoặc browser RSS riêng |
| C34 | Handoff/demo/USB procedure/document links | **PASS** | Docs được tạo/cập nhật và link/file checks; không phải PASS cho demo traffic/USB chưa có |

Lệnh cuối: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/audit-final-tests --junitxml=work/audit_junit.xml`.

## 6. Các lỗi phát hiện

1. Refresh list chưa invalidated capability cache, có thể giữ raw/driver blocker cũ15s.
2. Capability cache giữ GUID đã rút vô hạn; repro41 hotplug giữ41 entries dù interface hiện chỉ1.
3. _live.finally có thể gọi restore mode dù quota từ chối trước spawn hoặc Popen thất bại; ứng dụng chưa kích hoạt adapter.
4. Refresh UI giữ selection nhưng xóa capability, thiếu query lại cho selection đó, khiến phải chọn lại để đọc chẩn đoán. Phát hiện từ luồng source, xác minh browser sau sửa.

Repro trước sửa: **4 failed/2 passed trong12.03s**, work/audit_repro.xml. Baseline trước sửa **265 passed/2 skipped,110.46s**. Không che các lần fail này.

## 7. Các lỗi đã sửa

- Cache có generation/lock: rescan clears retired evidence, stale concurrent probe không repopulate cache; current list tối đa32 interface. Tests refresh/raw-state,41 hotplugs và concurrent removal đã chạy.
- Chỉ restore khi child capture đã được tạo và đã yêu cầu monitor change. Trước spawn → not_activated; không yêu cầu đổi mode → not_requested, không chạy setter. Chỉ GUID đã chọn; USB-child-failure tests dọn readers/provisional data.
- UI Refresh tự reprobe adapter còn được chọn; browser đã xác minh Npcap raw bật/managed-only blocker sau Refresh mà không chọn lại. Có mô tả restoration dễ đọc.
- Bổ sung thời gian/load-count artifact đo thật một lần và per-stage probe; không sửa weights/class/order/policy. Targeted sau sửa: **82 passed/1 data skip,65.56s**; final toàn suite ở mục5. Đã kiểm tra AST64 files.

## 8. Chưa thể sửa/xác minh và lý do

Không có phần cứng capture phù hợp hoặc dữ liệu thật để mở các gate blocked. CSV Replay/Pause/Resume/sliding/global-report-range/editable policy/caps chưa có, không đổi heuristic/kiến trúc chỉ để báo đủ checklist. Cần thống nhất mở rộng nếu rubric bắt buộc. Không chứng minh leak-free nhiều giờ hoặc full pentest; upload-abort timing thủ công trên loopback chưa đáng tin, UI permanent-delete chỉ Keep branch (API execution/protection tested). Windows batch interrupt exit1 còn được ghi đúng ở mục15.

## 9. Benchmark thực tế và tối ưu

Lệnh: `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --audit` → **exit0**, work/audit_resources.json. Workload controlled software-test:24.000 CSV rows,500 PCAP+500 PCAPNG frames,3×500 timestamped Replay, review/CSV/PDF/HTTP/WS. Không phải traffic thật/efficacy. Browser/pytest/preview khác đã dừng trước probe; RSS không gồm browser.

- Startup→first health **3.185s**. Artifact hashing/deserialization/schema/config **104.97ms**, load_count1; không gồm Python/library imports.
- Peak simultaneous server+children/TShark **322.21MiB**; wall **37.306s**, observed CPU **28.609CPU-s**, mean **6.39% toàn máy**. Sampling yêu cầu20ms, thực tế có thể thưa hơn theo scheduling; CPU delta có thể lệch stage một interval, child CPU cuối có thể bị bỏ lỡ.
- Health **181 requests**, median/p95/max **22.26/104.49/141.99ms**.

| Stage | Peak tree RSS MiB | Observed CPU-s | Mean CPU whole machine | Sampled seconds |
|---|---:|---:|---:|---:|
| startup | 208.70 | 2.41 | 6.23% | 3.220 |
| idle_before | 187.87 | 0.06 | 0.10% | 5.018 |
| frontend | 189.91 | 0.14 | 1.48% | 0.794 |
| csv | 202.25 | 16.38 | 13.26% | 10.292 |
| pcap | 322.21 | 4.17 | 11.25% | 3.089 |
| pcapng | 306.97 | 0.59 | 10.38% | 0.477 |
| replay_1 | 306.86 | 1.17 | 3.48% | 2.803 |
| reports_and_review | 207.37 | 0.25 | 3.67% | 0.568 |
| replay_2 | 311.72 | 1.30 | 4.10% | 2.638 |
| replay_3 | 311.61 | 1.70 | 5.20% | 2.727 |
| idle_after | 207.92 | 0.14 | 0.23% | 5.036 |
| shutdown | 207.90 | 0.30 | 3.97% | 0.623 |

Idle có health polling5Hz trong5s, không phải CPU lúc tuyệt đối không có request. Throughput bao gồm pipeline; PCAP đầu có cold TShark registry probe, không dùng chênh PCAPNG làm benchmark so sánh format.

| Input | Samples | Analysis seconds | Samples/s | Model-only mean ms/sample |
|---|---:|---:|---:|---:|
| csv | 24,000 | 10.159 | 2362.43 | 0.0693 |
| pcap | 500 | 3.014 | 165.91 | 0.1052 |
| pcapng | 500 | 0.348 | 1436.55 | 0.1059 |

Model-only là tổng predict_proba batch time/chia samples, chưa gồm extraction/preprocess/store. Latency Replay dùng monotonic scheduler-release→prediction/store, không trừ timestamp capture cũ với wall clock:

| Cycle(500 frames) | Prediction mean ms | Store mean ms | Store p95 ms | Idle tree RSS MiB |
|---|---:|---:|---:|---:|
| 1 | 287.32 | 307.30 | 563.85 | 202.59 |
| 2 | 288.77 | 306.60 | 565.74 | 207.40 |
| 3 | 279.39 | 297.81 | 554.86 | 207.39 |

Start→first nonempty WS policy hint đúng session **1550.95ms**, gồm startup/evidence accumulation/publication/polling. Không phải attack-onset/radio latency. Quantiles cap512 mẫu gần nhất; cycles này500 samples, invalid0. Live boundary đã instrument từ complete Dumpcap pipe record, chưa có physical measurement. Ba cycles/37s không chứng minh không leak nhiều giờ.

Disk: probe source/test/docs/assets snapshot **0.99MiB**, model directory including old plots **13.08MiB**, .venv **370.69MiB**, SQLite sau shutdown **14.34MiB**, WAL/SHM0. Probe captures/reports **38,924/288,563 bytes**, uploads0. Cleanup **209 closed owned files/33.29MiB**, unknown DB skipped2; không recursive delete hoặc đụng user data/model/nested/default runtime.

Snapshot sau cleanup: project+Wireshark **797.36MiB**, work **119.34MiB**, dưới3GiB/128MiB. Snapshot logical regular-file sizes gồm nested duplicate/work, trừ existing training data và base Python/system driver/font/browser; không phải NTFS allocated clusters. Doc/evidence thêm ít KiB được kiểm tra lại ở audit_final_checks.json.

## 10. Hạn chế phần cứng

Read-only8 interfaces, AX201160MHz driver23.120.0.3/current managed/channel52/EN10MB-DOCSIS; Npcap1.90 raw enabled/service running. Blocker monitor_unsupported, không còn npcap_dot11_disabled. Không kết luận card vĩnh viễn không hỗ trợ. Không ép mode/cài driver/đổi Registry/thu mạng. Physical USB acceptance còn mở; [Live guide](docs/LIVE_MONITORING_GUIDE.md).

## 11. Hạn chế dataset/model

AWID2/WEP/bốn class/uncalibrated scores không bảo đảm home/WPA2/WPA3 efficacy. Không test độc lập hoặc metric AWID Test mới vì thiếu file; JSON metric=null/not_run, không dùng train thay thế. Source training cũ có test_bad_cols ảnh hưởng valid_cols/X_train; đây là rủi ro phương pháp cần review, chưa đo leakage/accuracy loss. Không sửa training/artifact trong audit. [Chuẩn bị dữ liệu](docs/INDEPENDENT_VALIDATION.md)

## 12. Feature mapping và preprocessing

PASS cho artifact75 indices/order vs booster names,155-column publisher table, label excluded, dtype/hex/boolean/capability-mask/sequence/TPC/units contracts và TShark5.0 exact field types. Hash6/6 cached primary sources khớp schema manifest; work/audit_ai_mapping.json, [FEATURE_MAPPING](docs/FEATURE_MAPPING.md). Missing key/type/ambiguous/truncated/non802.11 bị chặn; genuinely absent giữ NaN; all-missing không Normal. Empirical same-frame real paired parity vẫn **BLOCKED BY TEST DATA**; contract checks không tự chứng minh toàn semantics trên traffic đích.

## 13. Checksum model trước/sau

Hai hash trước/sau bằng nhau (work/audit_before.json/audit_after.json và resource JSON). Engine chỉ cấu hình n_jobs trong memory; không train/save/evaluate_and_save:

```text
wifi_ids_lgbm.pkl  96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9
model_features.pkl 44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88
```

training_meta đối chiếu75 features/250 rounds/1000 trees với model thật. Accuracy0.983233/macroF1 0.900812 giữ nhãn historical, không ngầm thành kết quả independent hoặc probability compromise.

## 14. File thay đổi

So SHA256 snapshot100 relevant files trước audit và file mới; không giả git diff. work/audit_changed_files.json. Evidence trong work/audit_* không lẫn source/user input. Root training files/model/dependency versions/nested duplicate không bị thay bởi audit.

- `AGENTS.md`
- `FINAL_AUDIT.md`
- `PROGRESS.md`
- `PROJECT_PLAN.md`
- `README.md`
- `backend/app/core/inference.py`
- `backend/app/services/capture_diagnostics.py`
- `backend/app/services/streaming.py`
- `backend/app/static/js/views/live.js`
- `docs/DEMO_DEFENSE.md`
- `docs/DEMO_SCENARIO.md`
- `docs/FINAL_STATUS.md`
- `docs/INSTALL_WINDOWS.md`
- `docs/LIMITATIONS.md`
- `docs/LIVE_MONITORING_GUIDE.md`
- `docs/USER_GUIDE.md`
- `scripts/verify_phase3.py`
- `tests/test_final_audit.py`

## 15. Khởi động/tắt

Chạy root start.bat → http://127.0.0.1:8000/. Có --no-browser/--port/--runtime-dir/--tshark, reuse D:.venv, không auto-install/train/download/capture. Đã chạy từ cwd D:/ và kiểm tra --help/missing env/spaced path qua tests. Trùng port trả WinError10048, cleanup, server gốc vẫn ok; same-runtime lock tests chặn instance thứ hai. Ctrl+C có Application shutdown complete, không traceback; cmd/PTY vẫn hỏi kết thúc batch và exit1 do interrupt, không khẳng định zero-exit launcher. Controlled child probe riêng shutdown exit0/0 children. [INSTALL_WINDOWS](docs/INSTALL_WINDOWS.md)

## 16. Sử dụng

[USER_GUIDE](docs/USER_GUIDE.md): phân tích input phù hợp, đọc quality/score/provenance, history/review, per-job report và Settings. Một active pipeline, bounded queues/WS/history/charts; DB200MiB incl sidecars/capture500MiB/report100MiB. Không auto-elevate/public bind. Stored XSS note trong test UI là literal text/0 injected img; PDF cũng vẽ text, no normal-operation console errors. API validation/path/SQL/headers/origin/WS/quotas/subprocess cleanup tests đã chạy; không phải full security certification.

## 17. Demo bảo vệ

[DEMO_SCENARIO](docs/DEMO_SCENARIO.md) là bản chính A/B+dàn ý báo cáo; DEMO_DEFENSE chỉ trỏ về bản này. Demo A không cần USB cho startup/model/UI, nhưng real CSV/PCAP/Replay/detection steps cần input thật; hiện thiếu thì ghi blocked, không tạo giả. Metadata/confusion matrix cũ phải nói đúng nguồn; alert không được bảo đảm xuất hiện.

## 18. Sau khi mua USB

Kiểm tra Windows/Npcap/Native-WiFi driver, cắm→Refresh→chọn USB→diagnostics→lab BSSID/kênh có phép→Start xác nhận decoded802.11→Stop kiểm tra mode/cleanup. Giữ Intel cho Internet; không đổi adapter khác. Ghi physical removal/duration/error/drops/latency/paired-feature/ground-truth evidence theo [LIVE_MONITORING_GUIDE](docs/LIVE_MONITORING_GUIDE.md). Không cần hardcode card mới hoặc viết lại app; driver quirks có thể vẫn cần xử lý riêng. Không bảo đảm efficacy chỉ bằng mua adapter.

## 19. Mức độ sẵn sàng bàn giao

**Bàn giao có điều kiện cho phần mềm/local academic demonstration trong phạm vi đã kiểm thử.** Không đánh dấu toàn đề tài PASS:8 criteria blocked và7 not-tested/unimplemented được công bố rõ. Các vấn đề đã tái hiện được đã sửa và hồi quy; weights giữ nguyên; hardware/data gates tiếp tục độc lập. Default runtime0 jobs/detections/alerts/reports/replay sources, production không seed mock; các test server/tab/port đã dừng và user data giữ nguyên. Check cuối ở work/audit_final_checks.json. Muốn nghiệm thu traffic thật cần input/hardware/provenance và thực hiện các gate còn mở, không che bằng số test hoặc training accuracy.
