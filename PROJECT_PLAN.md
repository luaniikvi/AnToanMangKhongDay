# WiFi Sentinel AI — project plan

## Product objective

Continue the existing AWID-CLS-R LightGBM project as a usable, local wireless IDS and university demonstration. Preserve all original functions: AI inference; CSV; PCAP/PCAPNG; AWID extraction; real live Wi-Fi monitoring; replay; SOC dashboard; threats; alert management; detection history; model insights; report export; settings.

Live monitoring is required. Hardware or schema problems must produce a truthful diagnostic and an unresolved verification task, never simulated success or removal of Live from scope.

## Current baseline and constraints

User-authorized USB-driver follow-up07/12/2026: after the explicit approval to handle the UB91/AR9271 driver, installed only Windows Update13c0bc29-429c-4dee-97c9-c9935015e1c6, hardware USB\VID_0CF3&PID_9271. Signed driver2.0.0.32/oem79.inf now reports PnP OK and monitor support on the USB named Wi-Fi. Existing Intel Wi-Fi2 remains Up. This is a specific authorized exception to the earlier no-driver-change audit scope, not permission to change other drivers/security/network settings or start capture. Physical802.11/Start/Stop and independent efficacy remain unverified. Details in PROGRESS.md.

Subsequent user-initiated Start07/12/2026 collected0 frames and failed restoration: ordinary mode setter denied access, elevated setter reported success without effect. Resetting only the selected USB verified managed mode; Intel stayed Up. Patched capture-error retention/UI so restoration cannot erase the capture diagnosis, tested with controlled dual failures. Backend restart and a correct authorized target/channel remain necessary before another real attempt; physical Live is not accepted. PROGRESS.md records the failed test run and corrected fixture rerun, without replacing historical results.

User-requested cleanup07/12/2026 removed verified regenerable bytecode/pip cache and closed CONTRACT-only test databases. The follow-up compaction archived 2,797 historical work files into work/evidence.zip (~6 MiB), verified CRC/content hashes, and removed the original work folders, including cleanup-20261207. Historical work paths in reports are now archive entries relative to work/; extract selected evidence only when needed. work/ now contains only evidence.zip and server-temp/. Keep the 13 small test source files: verification/demo scripts import their helpers. Model/data/source/runtime boundaries remain unchanged. PROGRESS.md records both cleanup steps; the original deletion manifest is inside the archive.

User-authorized usability follow-up07/12/2026: automatically read the current Windows Wi-Fi association and fill the target BSSID, with named selection, explicit refresh and manual/error fallback. Read-only Native Wi-Fi current_connection queries run off the API event loop, release native resources and never scan/change adapters or begin capture. Keep capture adapter selection independent from the adapter identifying the target network. All original model/provenance/physical-Start gates remain in force. Evidence and verification details are appended to PROGRESS.md.

Final Audit 05/12/2026 follows Phase7 at the user's explicit request. Fresh read-only evidence finds **8 interfaces / Npcap1.90 / Dot11Support=true**; AX201 still reports managed/EN10MB-DOCSIS, leaving monitor_unsupported and physical acceptance blocked. Historical raw-disabled observations below remain dated evidence. Executed regression:274 passed/2 data skips; no dataset/training/driver changes. Current acceptance gaps and handoff are in FINAL_AUDIT.md, not a blanket all-feature/hardware PASS.

- Project: `D:\AnToanMangKhongDay-main`; leave its nested duplicate untouched.
- Source initially came from an extracted GitHub download. On07/12/2026 the user explicitly authorized pushing the current source to luaniikvi/AnToanMangKhongDay; local Git metadata now exists, based on fetched origin/main history. Earlier no-Git observations remain historical.
- Existing model: LightGBM, AWID 2 / AWID-CLS-R, 75 positional input features, four classes (Normal, Flooding, Impersonation, Injection).
- Artifact metadata reports 250 rounds, 1000 trees, accuracy 0.983233, macro F1 0.900812. These are previously recorded dataset results, not new application or live measurements.
- Pickle metadata records scikit-learn 1.9.1. Environment compatibility must be verified with the supplied artifacts.
- No independent CSV/PCAP sample is presently supplied in this root. Do not download the training dataset.
- Capture tools were not found during the initial audit. Phase 2 found the existing TShark 5.0.0 at `D:\Wireshark\tshark.exe`; reuse it without installation. Phase 5 read-only diagnostics found running Npcap with raw 802.11 disabled (Dot11Support=0), and Wi-Fi 2 reporting only managed mode/current EN10MB and DOCSIS link types. Physical capture acceptance remains blocked/unverified; retain the evidence rather than infer permanent card incapability.

## Selected architecture

Python + FastAPI + Uvicorn/Pydantic. Standard-library sqlite3 with a bounded single-writer service. One process/model instance. HTML/CSS/vanilla JS and a pinned, locally served Chart.js asset. REST for commands/history and WebSocket for bounded, throttled event summaries. No frontend build toolchain, external CDN requirement, ORM, message broker, container, required VM or GPU.

The existing training files stay available but are never invoked by application startup. A shared inference adapter reuses existing artifact loading and numeric/hex preprocessing. Training-only plotting/network imports may become lazy to reduce inference memory and dependencies.

Planned layout (create only when a phase needs it):

```text
backend/app/
  config.py
  core/                 inference, preprocessing, schema, capture, extraction, detection
  api/                  REST + WebSocket endpoints
  database/             sqlite3 schema, repositories, retention
  services/             jobs, capture lifecycle, reports, resource monitoring
  static/               HTML, CSS, vanilla JS, local Chart.js
tests/
scripts/                Windows launch and verification utilities
docs/
runtime/                quota-managed database, captures, reports (ignored by Git)
work/                   bounded cache, temporary files and measurements (ignored by Git)
```

## End-to-end data paths

1. Offline CSV: validated 154/155-column AWID CSV -> chunks -> legacy-compatible preprocessing -> shared inference -> results/optional ground-truth metrics.
2. Offline PCAP: file/link-type validation -> verified TShark 802.11/Radiotap extraction -> AWID mapping -> the same inference -> results.
3. Replay: previously captured data plus original timing -> the same processing -> events explicitly marked Replay, not live evidence.
4. Live: verified Windows interface/Npcap capability -> long-running Dumpcap/TShark capture -> bounded queue -> verified feature extraction -> batch inference -> detection/alert aggregation -> SQLite -> WebSocket -> dashboard.

Real-time processing must use only features available at prediction time. Any required observation window or completed flow contributes to explicitly measured detection latency. Preserve the training definition; do not silently redefine a feature to get earlier predictions.

## Phases and acceptance gates

| Phase | Scope | Acceptance evidence |
|---|---|---|
| 0 — Audit and documents | Preserve files, record hashes/environment, update AGENTS/plan/progress | Existing behavior and missing dependencies/data documented; no model changes |
| 1 — AI Inference Engine (completed; regression checked) | Shared model, class mapping, raw/prepared inputs, validation, batching, quality states, model metadata | Contract/unit tests; legacy CLI parity; hashes unchanged; measured CPU/RSS/disk; real-data parity separately pending if no sample exists |
| 2 — CSV and verified PCAP extraction (completed; regression checked) | Chunked CSV with/without labels, progress and export; PCAPNG/PCAP parsing, field availability and version checks | Official AWID-index/TShark mapping for all required features; compatible captures processed; incompatible link types rejected; no invented fields; independent parity still pending |
| 3 — Backend API and Database (completed; regression checked) | FastAPI/Uvicorn, background jobs, bounded sqlite3 service, WebSocket hints, sessions/history/dashboard, manual alert review, settings and retained-history CSV export | API/error/upload/restart/WS tests; combined SQLite/WAL/SHM budget; retention; responsive loop; one shared model; resource probe; no training |
| 4 — SOC dashboard (completed; regression checked) | Responsive Vietnamese dark SOC UI, analysis, alerts, history, insights, reports, settings | Real API values only; local Chart.js; eight routes; paginated tables; throttled charts and honest states; actual browser QA |
| 5 — Genuine Windows live monitoring + Replay (software implemented; regression checked, hardware gate pending) | Interface/driver/mode/link-type evidence; explicit authorized Start/Stop; continuous Dumpcap pipe; bounded queues, verified AWID batch extraction/inference; timestamped recorded-source Replay and UI/WebSocket/history/report integration | Software contracts and actual model/TShark Replay tests; physical capture remains blocked by current Npcap raw configuration/current mode report. No simulated Live success; genuine recorded-data/independent/hardware acceptance remains explicit |
| 6 — Threat Alert Engine, history and reports (implemented and verified) | Evidence-based prediction clusters, fixed source-time/CSV-row windows, deduplication/episode gap, explained review priority, lifecycle/audit, search/filter/pagination, CSV/PDF and defensive guidance in dashboard | Actual model/TShark, API/WS/browser/PDF checks and measured resources. No attack-confirmation or independent-efficacy claim |
| 7 — Testing, Optimization & Finalization (current user-approved scope) | Full regression/API/UI/error/security checks, bounded workload and latency measurements, scoped fixes, start.bat, installation/use/demo/future-evaluation documentation | Preserve artifacts; record actual tests/resources and unavailable AWID Test/independent/hardware gates separately. Launcher and demo docs from the older Phase 8 are included by explicit user request. See PROGRESS.md and docs/FINAL_STATUS.md |
| Future acceptance / optional release | Independently labeled input, real paired PCAP/AWID parity, authorized compatible physical Live and any external publication | Data and hardware acceptance remain pending until evidence exists. External publication is outside this task; no training, dataset download or driver change is implied |

The current user explicitly authorizes Phase 7 finalization and the Windows launcher, complete documentation and demonstration scenario. Reuse Phases 1–6. Independent data is absent; use AWID Test only if actually present, without downloading it. Missing input is recorded as not run, never as passed. Read-only hardware checks are in scope; no Npcap/driver changes, heavy installation or automatic network capture. This task does not authorize external publication.

## Phase 1 contract

- Load trusted artifacts once per process, check both artifact hashes and classes, and validate model feature order against the saved feature list.
- Use the current `preprocess_for_inference()` for raw AWID values. Preserve NaN, float32 and hex conversion; reject malformed values rather than silently destroying a whole feature column.
- Accept raw positional AWID frames and explicitly named model features; support one row and bounded multi-row batches. No packet parsing is claimed in this phase.
- Return class id, label, prediction score, class probabilities, timestamp, mode, data coverage, inference time and processing time.
- Report low confidence separately. All-missing/insufficient samples produce no fabricated class or probabilities.
- Prediction scores are uncalibrated. Runtime records never inherit stored dataset accuracy as their confidence.
- Default to two inference threads, bounded batch size and a bounded synchronous response. Future file jobs consume chunks; future API runs blocking inference outside the event loop.
- Test fixtures may test the contract and CLI parity, but do not establish detection accuracy. No independent-data benchmark is possible without independently labeled inputs.

## Phase 2 implementation and acceptance

- Offline synchronous services and `scripts/analyze_file.py` / `scripts/run_analysis.ps1`, reusing the shared Phase 1 engine. No API, UI, database, capture or Replay scheduler.
- CSV: strict per-record 154/155-column AWID 2 validation, optional exact publisher header; explicitly selected prepared-feature CSV requires all 75 feat_N headers. Chunk by rows and input bytes; reject malformed numeric/hex values, labels and inconsistent widths. Stream results and accumulate labeled metrics in fixed 4x4 state.
- PCAP/PCAPNG: bounded structural preflight, support little/big-endian containers, confirm all link types 105/127, reject mixed Ethernet and snaplen-truncated data, require actual decoded 802.11 frames. TShark uses read-only `-r`, never a capture interface.
- `backend/app/core/data/awid2_schema.json` records the released publisher table, the 75 retained indices, original dissector evidence, explicit modern fields/types and historical conversions. Verify TShark 5.0.x and all required field types before extraction. Missing registered fields and ambiguous repeated observations block analysis; genuine per-frame absence remains NaN.
- Historical capability masks, sequence rename, boolean/hex representation, units and the TPC reserved-byte semantic change are documented in docs/FEATURE_MAPPING.md. Independent paired PCAP/CSV equality for real traffic is still pending; contract fixtures do not replace it.
- Bound TShark stdout queue, line bytes, stderr retention and execution time; clean up children/pipes/readers on failure, cancellation or early iterator close. Publish CSV only after successful completion; never overwrite user files. Bound reports and clean owned partial files.
- Phase 1 regression baseline: 44 passed, 1 skipped. Combined Phase 1/2 verification: 112 passed, 2 skipped (independent inputs absent). Resource probe includes actual TShark child RSS/CPU and explicit constructed-file scope; exact measurements are in PROGRESS.md.
- Phase 2 implementation is complete at the file/CLI contract level. Independent efficacy, paired real extraction parity, and Windows capture/hardware remain separate open acceptance tasks. Phase 3 is now explicitly authorized and described below.

## Phase 3 implementation and acceptance

- One loopback Uvicorn process without reload; FastAPI lifespan owns the shared engine, OS runtime lock, one analysis worker, one sqlite3 writer and a throttled WebSocket publisher. No training on import/startup, no interface/driver action.
- Direct streamed uploads (not server paths/multipart): CSV up to 32 MiB, captures up to 64 MiB by default. Admission includes uploads and queued/running jobs (3 total); row/byte chunking reuses Phase 2. Filename, body, schema, data, time and pagination validation; explicit timeout/cancel/error states and temporary-copy cleanup.
- Persist analysis sessions/jobs, bounded detection details, manual review alerts, metadata, settings and reports. Return both full-file summary counts and explicit retained/omitted detail counts. Hide provisional results by default and discard them on failure/cancellation/recovery.
- Default SQLite budget is 200 MiB including WAL/SHM. Limit main file to 40% (80 MiB), checkpoint/truncate before the next write, disable transaction cache spilling, bound requests/transactions, refuse pinned WAL growth, retain/prune eligible history and test physical page reclamation. Open alerts/reports/active jobs remain protected.
- Bounded history: 20,000 detail rows/job, 100,000 total, 200 jobs, 30-day age policy; full input analysis continues after detail retention fills. Old eligible completed sessions are pruned under count pressure. Report API explicitly exports retained details, with a total-input coverage indicator.
- At Phase 3 completion, dashboard counts used completed sessions and alerts were manual reviews of eligible non-Normal predictions; automatic policy/aggregation was pending. Phase 6 below implements that policy and keeps completed-history totals separate from active event/stream state.
- WebSocket hints include provenance/server ID/sequence, bounded coalescing and subscriber byte/item queues, overflow/resync instructions and cleanup. Reconnection requires REST refresh; no durable replay claim. Host/Origin/CORS are local-only, no external documentation CDN.
- Regression baseline: 112 passed, 2 skipped. Combined final verification: 171 passed, 2 skipped; independent user inputs are still absent. Exact resource observations and limitations are recorded in PROGRESS.md; implementation guide is docs/USER_GUIDE.md.
- This is the Phase 3 handoff. The user's subsequent Phase 4 instruction authorizes the UI described below; Live/Replay, automatic alert policy and independent efficacy remain pending.

## Phase 4 implementation and acceptance

- Eight hash routes served by the same FastAPI app: Dashboard, Live Monitoring, Packet Analysis, Threat Alerts, Detection History, AI Model Insights, Reports and Settings. Root `/` serves the UI; `/api` exposes application metadata. No frontend build or package-manager runtime.
- Locally pinned Chart.js 4.6.2 UMD/MIT asset; verified npm package SHA-512 integrity and file SHA-256 provenance. Local SVG icons/system fonts; strict self-hosted script CSP and existing loopback Host/Origin checks.
- Dashboard counts, quality states, timing, charts, jobs and storage are REST-derived. Charts have at most 300 points and are destroyed on route changes. Empty state is explicit, and packet rate remains unavailable without Live.
- Raw-file XHR upload with actual byte progress, backend admission/validation/errors, bounded paginated detail rows, full summary versus retained coverage, cancellation request and protected delete confirmation. No browser feature fabrication or client-side estimator.
- History filters, manual review alert lifecycle, retained-history CSV create/download/delete and validated persisted settings reuse Phase 3 endpoints. Model insights expose the real 75-entry mapping, checksums, stored training PNGs and current new-job settings; historical accuracy/F1 are clearly distinguished from independent or current-network efficacy.
- WebSocket hints trigger throttled authoritative REST refresh. Exponential reconnect, REST resync, fallback polling, hidden-tab rendering suppression, route abort/cleanup, reduced motion, keyboard focus/dialog handling, mobile sidebar and Dark/Light Mode.
- Phase 1–3 baseline: 171 passed, 2 skipped. Phase 4 adds 14 HTTP/static/schema/security tests; combined suite: 185 passed, 2 skipped. Real browser QA covers all eight routes, actual CSV/PCAP/PCAPNG submission, missing/wrong-schema/wrong-link inputs, pagination/filters, report download, manual review, settings, responsive layouts and backend disconnect/reconnect. Test files are explicitly CONTRACT-only.
- Resource probe extends the existing verification script with `--frontend`; browser rendering is checked separately and browser RSS is not claimed measured. See PROGRESS.md for exact evidence and limits, docs/USER_GUIDE.md for use.
- This is the Phase 4 handoff. The user's subsequent Phase 5 instruction authorizes the implementation below; automatic alert policies and independent evaluation remain pending.

## Phase 5 implementation and acceptance

- Read-only interface discovery through Dumpcap; Npcap registry/DLL/service evidence and current link types; WlanHelper modes/current mode/channel. Never use `-I` or change adapter state in discovery. Support is reported separately from decoded-frame verification, with unknown/missing/permission/unsupported states retained.
- Live Start validates network BSSID, authorization and monitor-mode acknowledgement. Returns a cancellable session ID before slow capability checks. One continuous passive Dumpcap PCAP pipe, a queue bounded by both count and bytes, complete-record validation, bounded transient PCAP batches, existing 75-feature extraction and the same shared LightGBM. Only decoded supported 802.11 frames establish `capture_verified`.
- Snapshot/restore previous Windows operation mode where query/permissions allow; report failed/manual restoration honestly. Stop terminates the owned capture, drains complete queued records, closes pipes/readers, disposes temporary copies and persists terminal state. No injection, jamming, channel hopping or automatic elevation.
- Replay source catalog distinguishes user-provided files from application-recorded Live files; retains hashes/timestamps and shares the 500 MiB capture quota. Replay schedules by original timestamp/speed, rejects timestamp regression, source mutation, incompatible frames and duration overflow, and never sets Live verification true.
- Modes persist in sessions/jobs/detections/summaries and CSV reports. Running details are provisional; cancellation/failure removes them from successful history. Status/rate/score/category refresh through bounded WebSocket hints and REST, with explicit per-session chart provenance and no seeded data. Automatic alert policy stays Phase 6.
- File jobs/uploads, Live and Replay use exclusive analysis admission with the original shared model, two inference CPU threads. Default Live queue 256 records / 4 MiB, batch <=128 records / 2 MiB / ~0.5 s; no retained payload by default. Optional source recording <=64 MiB, combined capture storage <=500 MiB. Database and existing retention limits remain enforced.
- SQLite schema v2 adds only an additive recorded-source table; v1 data migrates in place and unknown databases remain protected. Source deletion is blocked while Replay pins it; restart recovers interrupted jobs and owned temporary copies without touching user originals.
- Current machine evidence: six interfaces, Intel AX201 driver 23.120.0.3, Npcap running with Dot11Support=0; current Wi-Fi link types EN10MB/DOCSIS and WlanHelper modes/current mode `managed`. Reconfigure/install Npcap with separately approved raw support, then re-query adapter/driver; use a compatible adapter or Linux if the current stack remains unsupported. No physical capture or driver change was performed during development.
- Actual hardware Live acceptance and independent/real recorded-data efficacy are pending. Constructed PCAP Replay and capture-pipe doubles establish software contracts only. See PROGRESS.md, docs/LIVE_MONITORING_GUIDE.md and work/phase5_* evidence for exact results and resource scope. This was the Phase 5 handoff; the current request authorizes Phase 6 below.

## Phase 6 implementation and acceptance

- A deterministic, versioned triage policy consumes actual inference outputs once, including samples beyond detailed-history retention. It requires predicted non-Normal, score >=0.80 and coverage >=0.20; at least three matching predictions in one fixed 10-second capture-time window, or 100-row CSV window, begin an episode.
- Group only within session/mode/category. Merge continuing eligible activity until a gap over 30 source seconds or 300 CSV rows; never invent MAC/device identity, time/rate or attack impact. Fixed windows are not sliding windows. CSV priority is capped at medium; high priority additionally needs 50 eligible samples in one source-time window, mean score >=0.90 and mean coverage >=0.50. These are review heuristics, not calibrated threat probabilities or efficacy thresholds.
- sqlite3 schema v3 atomically saves bounded policy state, evidence membership and alerts with observations. v1/v2 manual reviews and report files survive migration. Evidence is provisional while running, valid on successful completion and invalidated on failure/cancel/restart. Invalidated evidence is excluded from active-alert counts.
- Lifecycle preserves reviewer state, explicit priority override and at most 20 recent actions. Additional eligible observations after a resolved review are flagged without silently reopening or hiding them; the UI acknowledges only the sample count actually shown.
- Search, literal parameterized filters, provenance, pagination and source-event links reuse history/alerts APIs. Lists are compact; full bounded evidence is read on demand. CSV preserves detection compatibility and adds event evidence/recommendations with spreadsheet-formula protection. PDF uses lazy local ReportLab and system Unicode fonts, at most 30 event summaries / 40 pages, with explicit truncation and CSV alternative.
- Dashboard and Live/Replay views show actual event updates via the existing bounded/coalesced WebSocket hints and authoritative REST. No seeded production data, hardcoded prediction, attack generation, driver change or automatic remediation. Guidance maps broad primary-source WLAN advice to model categories and labels this interpretation.
- Exact historical Phase 6 tests, CPU/RSS/disk, rendered PDF/browser evidence, hashes and remaining hardware/independent-data gates are recorded in PROGRESS.md and docs/USER_GUIDE.md. The current user request proceeds to Phase 7 below.

## Required API surface (implemented in its phase)

Preserve `/api/health`, `/api/model/info`, `/api/model/metrics`, `/api/analyze/csv`, `/api/analyze/pcap`, `/api/analysis/jobs`, `/api/analysis/jobs/{id}`, `/api/dashboard/stats`, `/api/interfaces`, `/api/capture/start`, `/api/capture/stop`, `/api/capture/status`, `/api/detections`, `/api/alerts`, `/api/alerts/{id}`, `/api/reports`, `/api/settings`, and `/ws/events` with their original GET/POST/PATCH/PUT roles. Add explicit replay lifecycle and report-export operations. No capture action is performed by a read-only health endpoint.

Planned SQLite entities: capture_sessions, analysis_jobs, detections, alerts, model_metadata, settings and reports. Index time/category/session queries. Use short transactions and bounded asynchronous handoff to one writer; no Redis/Kafka.

## Required SOC screens and behavior

- Dashboard: total/normal/threat counts, active alerts, packet rate, detection latency, model and capture state, activity/distribution/timeline charts and recent alerts. Distinguish current-session telemetry from dataset metrics.
- Live: interface capability, Start/Stop, MACs where available, frame type, timestamp, class/score, filters, queue/drop/overload state.
- Analysis: CSV/PCAP/PCAPNG drag/drop, validation, progress, summary, search, label filters, paginated rows and CSV export.
- Alerts: category, explained severity, evidence, score, first/last seen, related-frame count, status and evidence-based defensive advice.
- History: time/category/severity filters, pagination and export.
- Model insights: real artifact metadata/checksum, recorded metrics, original confusion matrix and feature importance. Global importance is not a per-frame explanation.
- Reports: per-session/time-period counts, categories/timeline, CSV and PDF if feasible. Settings: interface, threshold, batch/duration, retention, reporting, theme and model version.
- Local assets and fonts, dark navy/slate SOC styling, cyan system status, green normal, orange/red alerts, restrained effects, responsive layout and optional light theme. No decorative nonfunctional controls or seeded production graphs.

## Resource budget and cleanup

- Under 1 GiB RSS in ordinary measured workloads, excluding the user's browser unless measured separately. Also report capture-child memory and browser scope, rather than hiding it.
- Under 3 GiB installed environment + application + runtime storage, excluding the existing training dataset and pre-existing base Python. Capture-system components are accounted for separately and their Windows system-path requirement is explicit.
- Initial CPU target: one server worker, two inference threads; one capture process per active session, not per packet.
- Bounded packet/feature queues by count and bytes; bounded per-client event queues. Initial design: at most 4096 pending packet records and 16 MiB queued metadata, subject to measured tuning.
- SQLite target 200 MiB total including sidecars. Admission limits, short readers, retention and checkpoint/space reclamation must be tested; deleting rows alone is not proof of disk reclamation.
- Combined retained capture/upload capture budget 500 MiB. Ring buffers and cleanup never delete active files; stop/admission-block honestly when safe reclamation cannot meet the quota.
- Cache/temp target 128 MiB after cleanup, reports 100 MiB, initial browser publish rate about 1 Hz, chart history at most 300 points and live table at most 500 rows. These are configurable engineering defaults, not detection claims.
- No full payload retention by default. Feature requirements and snaplen must be reconciled before reducing captured bytes.
- Record actual dependency versions, phase time, process CPU/RSS and project/environment/cache sizes after each phase. If a target is exceeded, record it and fix or explicitly defer it.

## Capture/schema acceptance policy

Phase 7 final software verification: **265 passed, 2 skipped**; measured server-tree peak **321.92 MiB**, project + existing Wireshark snapshot **777.80 MiB**, health API p95 **125.44 ms**. Windows launcher, user/install/demo/future-independent-validation docs are delivered in this approved scope. Details/coverage/latency boundaries are in `docs/FINAL_STATUS.md` and `PROGRESS.md`. AWID Test absent, independent efficacy, empirical real paired feature parity and physical Live remain open gates; no dataset download/training/driver change was used to bypass them.

Npcap raw 802.11 support and adapter/driver monitor mode must be confirmed; a working Ethernet capture or interface listing is insufficient. Differentiate capability reporting from a successful short capture. An inconclusive diagnostic is `unknown`, not an invented unsupported-driver explanation.

AWID 2 is older WEP testbed data. Model availability does not establish useful performance on WPA2/WPA3, other adapters or a home network. Verify the official 154-field AWID schema, the 75 retained indices, TShark version/aliases, missing-value semantics, units and repeated-field aggregation. Record each mapping's evidence and status in docs/FEATURE_MAPPING.md. Block unverified extraction rather than fill invented values. Linux is a supplemental capture route when Windows hardware cannot satisfy the same contract, not a required VM or substitute for implementing the Windows path.

## References used in design

- Original repository and supplied Master Prompt; the user's amended architecture takes precedence over its old frontend/ORM stack.
- https://icsdweb.aegean.gr/awid/awid2
- https://npcap.com/guide/npcap-devguide.html
- https://npcap.com/guide/npcap-users-guide.html
- https://www.wireshark.org/docs/man-pages/dumpcap.html
- https://www.chartjs.org/docs/latest/getting-started/integration.html

## User-authorized UI/UX upgrade — 2026-12-08

Implemented on the existing architecture and eight routes; see [UI/UX implementation and verification](PROGRESS.md). Delivered both local themes, serif typography, collapsible navigation, responsive views, truthful job pipeline and persistent chart/dashboard updates. Browser verification covers32 route/viewport combinations plus eight Light desktop views; applicable Python checks68 passed/4 deselected, final frontend subset14 passed (overlapping checks). Current-machine TShark/launcher harness limits and absence of independent traffic/physical Live/long-duration capture evidence remain explicit. Earlier Phase7 figures above are historical measurements, not a re-certification on this machine.

## Repository cleanup — 2026-12-08

User requested a minimal runnable repository. Removed seven historical phase/UI handoff documents and the redundant PowerShell server wrapper. Current guidance remains in README, install/user/live/mapping/demo/limitations documents; historical verification stays in PROGRESS. Preserve backend/static assets, both trusted artifacts, original CLI modules, tests and resource probes. Windows entry point is start.bat; Linux entry point is scripts/serve.py. This cleanup adds no product phase or publication.
