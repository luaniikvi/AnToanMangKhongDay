# WiFi Sentinel AI — progress

## Current authorization

The user explicitly authorized Final Audit & Acceptance Testing after Phases1–7: audit/retest/fix demonstrated defects, preserve model/data/architecture, measure resources and deliver FINAL_AUDIT plus demo/live/limitations guides. The user's updated raw802.11 setup was rechecked read-only: Npcap1.90/raw enabled,8 interfaces; AX201 still reports managed-only. No hardware capture, driver/Registry/network change, dataset download, training or external publication is authorized/claimed. Earlier phase sections are historical; current acceptance and unsupported/data/hardware gates are in FINAL_AUDIT.md and the Final Audit section below.

## Audit baseline

- Root: `D:\AnToanMangKhongDay-main`. Nested duplicate left untouched.
- No `.git` directory: this is an extracted source download, so a repository git-status check is unavailable.
- Existing project `.venv` on D: uses the existing Python 3.13.17 base installation. pip cache is configured on D:.
- Initial audit found no Phase 1 libraries in that environment. After the user approved Phase 1 and granted network access, inference/test dependencies were installed into the existing D: environment; cache and install/test temporary files stayed on D:.
- Initial audit found no TShark/Dumpcap in PATH or `C:\Program Files\Wireshark`. Phase 2 found existing TShark 5.0.0 at `D:\Wireshark\tshark.exe` and reused it. Phase 5 read-only diagnostics found six capture interfaces, running Npcap with Dot11Support=0, and Wi-Fi 2 reporting only managed mode/current EN10MB and DOCSIS link types. No physical packets have been captured; hardware evidence is in `work/phase5_hardware.json`.
- No independent AWID CSV or compatible PCAP sample is supplied. No dataset will be downloaded.
- Stored training results: accuracy 98.3233%, macro F1 90.0812%, 75 features, 250 rounds/1000 trees. These are historical metadata, not independently reproduced measurements.
- Static pickle metadata identifies scikit-learn 1.9.1. Actual loading and inference-contract compatibility were verified with LightGBM 4.7.0 / scikit-learn 1.9.1; exact installed versions are in requirements-lock.txt.

## Protected artifact baseline SHA-256

| Artifact | SHA-256 |
|---|---|
| saved_models/wifi_ids_lgbm.pkl | `96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9` |
| saved_models/model_features.pkl | `44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88` |

## Phase status

| Phase/module | Status | Evidence / remaining work |
|---|---|---|
| Architecture and development rules | Updated | AGENTS.md and PROJECT_PLAN.md reflect the amended stack and complete product scope |
| Phase 1 inference engine | Implemented; contract verified | Actual supplied model loads; shared instance, bounded batching, class mapping and data validation work; no training or artifact writes |
| Phase 1 tests | 44 passed, 1 explicitly skipped | Strict warnings-as-errors run; CLI parity on a constructed contract fixture passes; user-supplied real-CSV parity skipped because input is absent |
| Phase 1 resource measurements | Startup/load probe complete | Observed peak RSS 171.65 MiB; project footprint about 424.36 MiB including environment/cache; no real-data throughput or live claim |
| CSV analyzer | Implemented; contract verified | Strict AWID 2/prepared schema, chunked reading/inference, labels/metrics, progress and bounded CSV export; Phase 3–4 add API upload/jobs and UI |
| AWID/TShark mapping and PCAP analyzer | Schema/type and file contracts verified; independent parity pending | All 75 indices resolved against the publisher table; TShark 5.0.x type/version gate; actual TShark on constructed 802.11 PCAP/PCAPNG, historical capability/TPC conversions, incompatible inputs rejected |
| Phase 2 tests/resources | Complete within measured contract scope | Combined 112 passed, 2 skipped; combined Python/children peak RSS 265.82 MiB; no independent traffic efficacy claim |
| API and sqlite3 | Implemented; Phase 3 verified | Loopback FastAPI/Uvicorn, one writer/analysis worker, bounded uploads/jobs/history, retention and combined SQLite/WAL/SHM admission |
| WebSocket transport | Implemented; verified | Throttled coalesced events, bounded producer/subscribers, reconnect/resync and cleanup; real Uvicorn/WS probe |
| SOC dashboard UI | Phase 4 implemented; Phase 5 integration verified | Eight real-API pages, local Chart.js, Dark/Light themes, responsive layout, uploads/results, manual review, reports/settings; actual Live diagnostics and explicitly labeled Replay controls/status |
| Phase 4 tests/resources | Complete within stated software scope | 185 passed, 2 skipped; actual browser QA; peak server/children RSS 317.12 MiB; browser memory and independent efficacy not measured |
| Live Monitoring | Software implemented; physical acceptance blocked | Genuine bounded Dumpcap pipe, complete-frame queue, AWID extraction/shared inference, Start/Stop/restore and WebSocket UI; Npcap raw disabled and current driver reports managed only. No simulated fallback or physical capture claim |
| Replay | Software implemented; real-source acceptance pending | Timestamp/speed scheduler for retained PCAP/PCAPNG, checksum/provenance/pinning, shared model, history/reports and Stop; verified with explicitly constructed CONTRACT inputs, never labeled Live |
| Phase 5 verification | 214 passed, 2 skipped | Actual model/TShark, API/WS and browser checks; resource evidence below. Two independent-input tests skipped because data is absent |
| Threat Alert Engine / review | Phase 6 implemented; software verified | Actual-output clusters with explained priority, fixed source-time/CSV-row windows, episode deduplication, evidence validity, reviewer override/acknowledgement and bounded action history |
| History/insights/reports/settings | Phase 6 integration verified | Search/literal filters/pagination and event links; actual model insights; compatible detail CSV, event-evidence CSV and bounded Unicode PDF summaries; no independent efficacy claim |
| Phase 6 checks | 247 passed, 2 skipped | 33 added contract cases, real model/TShark/API/WS integration, browser review/export/Replay checks, rendered four-page PDF, unchanged artifacts; resource scope below |

## Audit issues to track

1. Legacy `main.py` defaults to more training. Application code must never call it without the non-training `--predict` path.
2. `evaluate_and_save()` writes model files even for evaluation, so it must not be used in Phase 1 read-only verification.
3. Existing preprocessing can turn a whole malformed feature column into NaN. New validation must reject malformed values before calling it while preserving conversion for valid input.
4. Existing module-level plotting imports are unnecessary for inference; move only those imports to their relevant training/report functions.
5. Training loss monitoring uses a slice of training data; it is not a separate validation set. Test-dependent column dropping also exists. No training changes are approved in this phase; record these evaluation limitations.
6. Model scores and metadata do not prove PCAP compatibility or real-time/home-network efficacy. Mandatory independent and hardware tests cannot be replaced by fixtures.

## Phase 1 changes (historical)

- Added architecture, approval/scope, model-protection, resource and live-correctness rules.
- Added phase acceptance gates and a full roadmap preserving all required product functions.
- Added the interface-independent inference package, tests, a resource probe and Phase 1 contract documentation.
- Moved only plotting/report and dataset-download imports inside their existing functions to keep inference imports lightweight.
- Runtime dependencies are scoped to inference; development dependencies add pytest and psutil. The supplied pickle's scikit-learn version is pinned.
- Static syntax verification passed. Protected model and feature artifact hashes still match the audit baseline.
- No training, model overwrite, dataset download, capture, driver installation or server start performed.

## Phase 1 verification results — 2026-12-04

- Dependency consistency: `python -m pip check` -> `No broken requirements found`.
- Initial unit run: 37 passed, 1 skipped. Fixed pandas deprecation warnings and extended mixed-quality/schema-error coverage.
- Final command: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase1-pytest --junitxml=work/phase1_junit.xml`.
- Final result: **44 passed, 1 skipped in 17.11 seconds**, no warnings.
- Tested real artifact loading; singleton/concurrent load; correct label mapping even when estimator class columns are reordered; actual model names/count; CPU/batch/response limits; hex/NaN conversion; malformed values/overflow; empty and wrong-width inputs; prepared-column order; insufficient/mixed data; low confidence; invalid model outputs; explicit artifact failures; strict JSON output; unchanged artifacts; and new-engine vs legacy `main.py --predict` agreement.
- Contract input fixtures and mock estimators are explicitly labeled in tests. Their predicted labels are not used as ground truth, traffic evidence or production alerts.
- Skipped test: `test_user_provided_csv_parity`, because `WIFI_SENTINEL_TEST_CSV` is not supplied. No independently labeled traffic has been evaluated and no new accuracy, recall or F1 is claimed.
- Runtime phase probe: `.\.venv\Scripts\python.exe -B scripts/verify_phase1.py` -> exit 0. Details in `work/phase1_resources.json`; test evidence in `work/phase1_junit.xml` (local, ignored by Git).
- Actual model and feature artifact hashes after tests and the probe equal the baseline values above.

### Measured resources

Scope: a fresh Phase 1 process importing dependencies and loading the actual model. No CSV was provided, so this is a startup/model-load measurement, not sustained inference, browser/API, PCAP or live-capture benchmarking. RSS sampled every 20 ms can miss shorter peaks.

| Measurement | Actual observation |
|---|---|
| Runtime inference thread setting | 2 |
| RSS after load | 153,272,320 bytes (146.17 MiB) |
| Observed peak RSS during startup/load | 179,990,528 bytes (171.65 MiB) |
| Wall time in probe | 6.075 s |
| Process CPU time in probe | 4.078 s |
| Mean CPU during probe, one-core basis | 67.13% |
| Mean CPU during probe, whole-machine basis | 5.59% |
| Project bytes, excluding root training-data directory | 444,974,887 bytes (424.36 MiB), includes the existing nested duplicate |
| D: virtual environment | 342,423,288 bytes (326.56 MiB) |
| Work/cache/test/report files at measurement | 74,953,881 bytes (71.48 MiB), below the 128 MiB cache/temp target |
| Plotting modules loaded in inference process | No matplotlib.pyplot or seaborn |

Small documentation updates after the probe add only a few KiB. The exact byte observations above are the timestamped probe snapshot, not a permanent storage guarantee. Full-application limits remain acceptance targets for later phases, including capture children and retained data.

## Phase 1 scope at completion (historical)

At Phase 1 completion there was no PCAP extractor, API, UI, database, Replay or live capture. Independent data was absent and semantic mapping was still pending. The user then authorized Phase 2; the following section supersedes that historical handoff for offline analysis only.

## Phase 2 verification — 2026-12-04

### Phase 1 check before implementation

- Read AGENTS.md, PROJECT_PLAN.md and PROGRESS.md before implementing Phase 2; updated scope to the user's latest authorization.
- Baseline command used strict warnings and the existing D: environment. Result: **44 passed, 1 skipped in 18.95 s**, recorded in `work/phase2_baseline.xml`. Skipped CSV parity still lacked user input.
- Both protected pickle SHA-256 values matched the baseline table before Phase 2. No training or evaluation/artifact-writing function was invoked.
- The root still has no `.git`; the nested duplicate was left untouched. No git init, commit or push.

### Implemented changes

- Added offline services in `backend/app/core`: bounded analysis contracts, strict CSV reader, PCAP/PCAPNG structural inspection, evidence-backed AWID extraction, bounded TShark process handling, streaming run/metrics and CSV export.
- Added `scripts/analyze_file.py`, `scripts/run_analysis.ps1` and `scripts/verify_phase2.py`. Reused the shared Phase 1 engine and its numeric/hex/float32 preprocessing. No new Python dependencies, model reload per chunk, training or dataset download.
- Added the canonical 155-column released AWID 2 schema and all 75 retained mappings in `backend/app/core/data/awid2_schema.json`. Source URLs and SHA-256 evidence include the archived university table and original/current Wireshark dissectors; details in `docs/FEATURE_MAPPING.md`.
- Runtime requires verified TShark 5.0.x fields and types. Retired capability features use exact masks on observed bytes. The initial integration test exposed TShark 5 calling the beacon/probe-response TPC byte Reserved; corrected extraction preserves AWID's historical signed Link Margin value using that actual byte. It does not manufacture a missing value.
- CSV accepts positional AWID 2 with/without labels and optional exact publisher header; prepared mode requires explicit selection and exact 75 names. Rejects width/encoding/numeric/label errors. Unknown CSV semantics are not established by column count alone.
- PCAP supports classic micro/nanosecond files, both byte orders, PCAPNG multiple sections and packet blocks. Requires all declared links to be raw 802.11/Radiotap and actual decoded Wi-Fi frames. Rejects Ethernet/mixed captures, truncation, malformed/ambiguous frames and missing/unverified mappings.
- Results are always Offline and include original row/frame, source time when available, quality states and checksums. Scores remain uncalibrated. No alerts, invented features, substitute labels or Live success are generated.
- Bounded chunks/lines/queues/stderr, cancel/timeout/early-close cleanup, fixed-size metrics, streamed CSV export with quotas and no overwrite. Partial results are provisional; failed file runs never publish a final export. Input SHA-256 and change detection are recorded.
- Updated AGENTS.md, PROJECT_PLAN.md, README.md and Phase 2/mapping documentation. The Phase 1 metadata test now reports publisher-schema mapping while keeping independent PCAP parity explicitly false/pending.

### Tests and fixes

- Phase 2 initial strict run identified the real TPC semantic difference above. After correction and additional integer-range/legacy-byte tests, the complete suite passed.
- Final review also fixed status reporting when an input is deleted between run creation and reading, and when the user interrupts with Ctrl+C. Both cases now close resources and record failed/cancelled rather than leaving a run marked running; dedicated regression tests pass.
- Final command: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase2-final --junitxml=work/phase2_junit.xml`.
- Result: **112 passed, 2 skipped in 45.22 seconds**, no warnings. This comprises the 44 Phase 1 tests and 68 Phase 2 tests; both optional user-input tests remain skipped.
- Real integration tests use the existing TShark and supplied model on explicitly constructed file fixtures: PCAP/PCAPNG, little/big endian, raw Wi-Fi, multiple PCAPNG sections/SPB, observed beacon/association/ADDBA/data/block ACK values and inference parity. Files are never transmitted.
- Contract tests cover every mapping conversion, boolean/hex/NaN handling, old bit masks/TPC bytes, strict CSV and labels, chunk row/byte bounds, prepared feature order, all-missing rows, metric exclusions, malformed containers, Ethernet/mixed links, snaplen truncation, tool version/types, missing executable, subprocess stderr/timeout/line limits, cancellation, early close, changed input, single-use runs, quota cleanup, no overwrite and non-training CLI behavior.
- Process-lifecycle tests use an explicitly labeled Python child double, not fake TShark/traffic. Rejection tests also use labeled tool-output doubles. They do not demonstrate capture or attack detection.
- Skipped: original `WIFI_SENTINEL_TEST_CSV` parity and `WIFI_SENTINEL_TEST_PCAP` compatibility, since neither input was supplied. No independent labeled traffic or paired AWID/PCAP extraction exists; no accuracy/recall/F1 is newly claimed.
- `pip check`: no broken requirements. AST syntax check: 24 Python files. Windows launcher `--help`: exit 0. No extra package installation.

### Measured resources

Probe command: `.\.venv\Scripts\python.exe -B scripts/verify_phase2.py --contract`. Result: exit 0; snapshot `work/phase2_resources.json`. Scope: fresh process, actual artifact load, 5,000 constructed CSV records, 2,500 constructed PCAP frames and 2,500 constructed PCAPNG frames, streaming predictions and export. This checks bounded I/O/integration on fixtures, not independent efficacy, maximum-size captures, sustained live traffic, browser/API or hardware capability.

| Measurement | Actual observation |
|---|---|
| Inference CPU threads | 2 |
| Python RSS after model load | 153,935,872 bytes (146.80 MiB) |
| Observed Python peak RSS | 180,568,064 bytes (172.20 MiB) |
| Observed simultaneous Python + all child peak RSS | 278,736,896 bytes (265.82 MiB) |
| Largest observed TShark child RSS | 109,830,144 bytes (104.74 MiB) |
| Probe wall time | 21.393 s |
| Parent CPU time | 24.609 s; 115.04% on a one-logical-core basis |
| Observed child CPU time | 2.547 s (sampled; may miss CPU immediately before exit) |
| Observed combined CPU / whole machine | 10.58% mean over this probe |
| Remaining child processes after analysis | 0 |
| Project/environment/work, excluding root training data | 455,715,794 bytes (434.60 MiB), includes the existing nested duplicate |
| Existing D: environment | 342,423,288 bytes (326.56 MiB) |
| Work/cache/test/probe storage | 85,566,167 bytes (81.60 MiB), below 128 MiB target |
| Existing D: Wireshark install, measured separately | 293,415,431 bytes (279.82 MiB) |
| Project + Wireshark install | About 714.43 MiB, below 3 GiB in this snapshot |

RSS sampled every 20 ms can miss short peaks; TShark and Windows conhost children are included in the simultaneous peak. Existing base Python and any Windows system-driver installation are outside these directory counts. No driver was installed or exercised. Ordinary fixture workload is under the resource targets; these observations are not an unmeasured guarantee for all inputs/full application. Documentation added after the snapshot changes disk totals by a few KiB only.

During development, removed only known research scratch files created for this phase (unused downloaded thesis/images, redundant source snapshot and full temporary TShark inventory) after checking paths stay in project work/. Kept source hashes/URLs and required reference evidence; no user dataset, nested project, artifact or user file was deleted.

### Artifact integrity and remaining acceptance

- Resource probe recorded both pickle hashes before and after; they exactly match the protected baseline above. Tests also check integrity. Model training metadata and artifacts were not rewritten.
- **Phase 2 implementation/file contracts complete.** Empirical equality of all 75 values on independently captured traffic paired with a trusted AWID CSV remains pending. The schema/type checks and small constructed frames do not prove every real frame variant.
- Independently labeled detection evaluation remains pending; AWID 2's WEP testbed does not establish modern WPA2/WPA3/home Wi-Fi efficacy.
- API/uploads/database, UI, Replay, alerts/history and real Windows monitoring were not implemented. Live remains mandatory later; interface/driver/monitor mode and actual authorized capture are unverified.
- This was the Phase 2 handoff. The user subsequently authorized Phase 3 explicitly; the section below supersedes its prior scope limit.

## Phase 3 verification — 2026-12-04

### Previous-phase checks and scope

- Read AGENTS.md, PROJECT_PLAN.md and PROGRESS.md, then updated authorization to Phase 3 only. Still work in the outer root; no `.git`, no init/commit/push and no changes to the nested duplicate.
- Baseline Phases 1–2: **112 passed, 2 skipped in 39.75 s** with warnings treated as errors. Evidence: `work/phase3_baseline.xml`. Both protected pickle hashes matched the original baseline before implementation.
- No independently supplied CSV/PCAP or paired AWID extraction exists. The same independent-data gates remain pending; fixture success is not an efficacy benchmark.

### Implemented backend

- Added `backend/app/main.py` with a FastAPI lifespan and `scripts/serve.py` / `scripts/run_server.ps1`. One loopback Uvicorn worker, no reload, two inference CPU threads. The existing shared engine and original model are reused; a new integration test observes exactly one artifact load across multiple jobs/info requests.
- Added sqlite3 schema/store/query modules: analysis sessions/jobs, detections, review alerts, model metadata, settings and reports. Parameterized SQL, indexes, foreign keys, short read-only connections, and one dedicated writer with count/byte/request bounds.
- Added streamed raw uploads, admission/reservations, one background analyzer, progress/cancel/status, crash recovery and owned-copy cleanup. API never accepts a model path, server file path or client SQL. CSV and PCAP/PCAPNG use Phase 2 validation/extraction unchanged.
- Added dashboard statistics, paginated/filterable history, session/job lifecycle, persisted settings and explicit retained-history CSV exports. Full-file summaries remain separate from capped detail retention. Failed/cancelled/recovered jobs discard provisional detail instead of publishing partial success.
- Added manual review alert creation and Open/Investigating/Resolved management. Alerts require a stored, completed, sufficiently confident non-Normal prediction. No automatic alerts or attack confirmation are generated; Phase 6 policy/aggregation is not implemented.
- Added WebSocket publisher with bounded coalescing, producer/subscriber byte and item limits, explicit resync on overflow/reconnect, limited ping protocol and disconnect/shutdown cleanup. Events are hints; REST is authoritative. No simulated traffic or seeded application data.
- Enforced local Host/Origin/CORS, JSON/body/file validation, upload idle/total timeouts, loopback defaults, bounded I/O concurrency and background maintenance. Capture/interfaces/replay actions return explicit 501; status endpoints identify Live/Replay as not implemented, and packet rate is null.
- Phase 2 CLI now takes the same OS runtime lock when exporting to default reports, avoiding an additional writer into the running server's managed report directory. Legacy training/predict behavior and model files remain intact.
- Added `docs/PHASE3_BACKEND.md`; updated AGENTS, plan, README, Phase 2 integration notes and this progress log.

### Resource and retention controls

- SQLite budget **200 MiB including WAL and SHM**; main-file page cap **80 MiB** reserves room for WAL/SHM. Checkpoint/truncate before another transaction, no cache spilling, bounded insert transactions, `journal_size_limit=0`, safe refusal when a reader pins WAL, and incremental vacuum. Tests at a scaled 2 MiB budget verify rejection/rollback and actual file reclamation; the resource probe separately measures default configuration.
- Writer queue: 32 items / 4 MiB, one request <=1 MiB, <=512 detections/transaction. Analysis admission: 3 uploads/jobs, one worker, <=4 KiB metadata/job and <=16 KiB total. File operations/inference/database work do not run on the API event loop.
- Default history: first 20,000 detail records/job, 100,000 total rows, 200 jobs, 30-day retention. Count/age pressure prunes eligible completed sessions, up to 16 per pass; active jobs, report-linked sessions and unresolved alerts are protected. Full file inference/metrics continues after detail retention fills; omitted detail is explicit in API/report metadata.
- Raw CSV uploads: <=32 MiB/file and total temporary CSV copies. Capture uploads: <=64 MiB/file, combined capture/active reservation budget <=500 MiB. Account for declared-but-unwritten bytes and unknown-length streams. Timeout: idle 30 s / total 120 s. Uploaded copies are deleted after job processing; originals are untouched.
- Reports: total <=100 MiB and 200 files, one export at a time, bounded page-by-page reads, owned partial cleanup and no overwrite. Download pins prevent deletion during transfer. No payload is stored in SQLite.
- WebSocket: approximately 1 Hz publication, <=32 pending events / 256 KiB, <=16 KiB/event; <=16 subscribers, each <=8 messages / 64 KiB. Overflow requires REST resync; no durable event replay claim.

### Dependencies and verification fixes

- Reused the D: `.venv`, existing base Python and D: TShark. Added only web/runtime and test dependencies; no SQLAlchemy, Redis, container, frontend toolchain, driver install or dataset download. Dependency versions are pinned in `requirements-lock.txt`; inference library versions are unchanged.
- Installed FastAPI 0.165.1, Uvicorn 0.55.0, Pydantic 2.14.4, Starlette 1.10.0, WebSockets 16.1.1 and their required dependencies. AnyIO 4.16.0 supplies framework cancellation shielding. Development client uses httpx2 2.18.0, as required to avoid the current Starlette TestClient deprecation. Removed the legacy httpx/httpcore/certifi packages introduced during this phase's initial dependency attempt; these were not pre-existing user dependencies.
- Initial API verification exposed a WebSocket disconnect cancellation race; cleanup now shields task joining and removes the subscriber before awaiting cancellation. Strict tests also identified two test-fixture SQLite contexts that committed but did not close; those now explicitly close. Final tests have no warnings, including resource warnings.
- Added failure coverage for upload timeout/limits, job capacity, cancellation, database quota and pinned WAL, failed terminal persistence, startup model failure, restart recovery, reports/active downloads and protected history. If terminal status cannot be committed, health is Degraded and new analysis admission stops; no durable Complete is claimed.

### Final tests

- Command: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase3-final --junitxml=work/phase3_junit.xml`.
- Result: **171 passed, 2 skipped in 63.80 s**, no failures/errors/warnings. This includes 112 prior-phase tests and 59 Phase 3 tests. The two optional user-data tests remain skipped because inputs are absent.
- Actual artifact/TShark integration passes through HTTP upload/job storage for CSV, PCAP and PCAPNG. Explicit contract records test alert/database/protocol rules only; they are not traffic, ground truth, production alerts or efficacy measurements.
- Tested one-time model loading, proper Offline provenance, full summary vs retained details, labels/metrics, all-missing data, late-file failure rollback, prepared validation, pagination/time/class/severity filters, traversal/pickle/unknown-field rejection, Host/Origin/CORS, upload bytes/timeouts, event-loop responsiveness, cancel/cleanup, no automatic alerts, manual review transitions, report quotas/pins/deletion, settings persistence, restart recovery, single-runtime ownership and Phase 2 CLI locking.
- Database tests cover WAL-pinned admission, scaled file/page cap and rollback, writer count/byte/message limits, protected retention, physical reclamation, transaction errors, unknown database preservation and writer shutdown. WebSocket tests cover real application delivery/reconnection, invalid messages, producer/subscriber bounds, overflow/resync, coalescing and cleanup.
- `pip check`: no broken requirements. AST syntax check: 44 Python files. Windows `run_server.ps1 --help`: exit 0. No model training/evaluation-save function was run.

### Measured Uvicorn/HTTP/WebSocket resources

Command: `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract` -> **exit 0**. Evidence: `work/phase3_resources.json`; server log and generated runtime under `work/phase3-probes/`. Probe starts a real isolated Uvicorn server, uses real HTTP/WebSocket connections, uploads 2,500 constructed CSV rows and 500 frames each of PCAP/PCAPNG, verifies input hashes and counts, exports/downloads CSV, reconnects WebSocket and shuts down through its private test-control pipe. No production shutdown API, browser, capture/driver operation or attack generation is involved.

| Measurement | Actual observation |
|---|---|
| Application workers / inference threads | 1 / 2 |
| Peak simultaneous server + descendant RSS | 324,538,368 bytes (309.50 MiB), includes TShark/Windows child processes |
| Peak probe client + server/descendants RSS | 362,958,848 bytes (346.14 MiB) |
| Sampling interval | 20 ms; may miss shorter peaks |
| Probe wall time | 20.785 s |
| Observed server-tree CPU | 18.797 s, approximately 7.54% whole-machine mean |
| Probe-client CPU, separate | 6.750 s |
| Health requests during jobs | 75 |
| Health latency median / p95 / max | 10.64 / 108.78 / 195.02 ms |
| Completed inputs | CSV 2,500 rows; PCAP 500 frames; PCAPNG 500 frames |
| Database after graceful shutdown | 2,342,912 bytes (2.23 MiB); WAL=0, SHM=0 |
| Graceful server shutdown / remaining children | True / 0 |
| Project/environment/work, excluding root training data | 515,370,707 bytes (491.50 MiB), includes existing nested duplicate |
| D: virtual environment | 363,165,684 bytes (346.34 MiB) |
| Work/cache/test/probe storage | 124,289,180 bytes (118.53 MiB), below 128 MiB target |
| Existing Wireshark install, separate | 293,415,431 bytes (279.82 MiB) |
| Project + Wireshark install | About 771.32 MiB, below 3 GiB in this snapshot |

CPU for exited child processes uses sampled per-PID maxima and may miss time immediately before exit. These are measured startup/file-workload observations, not a browser, maximum-file, sustained capture or full-product guarantee. Old test directories were retained and counted; no recursive cleanup was required to meet the storage target. Existing base Python/system-driver storage is outside these directory counts. Documentation updates after the probe add a few KiB only.

### Integrity and remaining scope

- Both protected hashes recorded before and after the probe match the baseline table, and the final read-only checksum check matches as well. No model/feature/training artifact was rewritten; no new dataset was downloaded.
- **Phase 3 implementation and software acceptance complete.** Server is stopped after verification; start it with `scripts/run_server.ps1` when needed. Only explicitly labeled test/probe data exists in isolated work runtimes; the default production runtime is unseeded.
- Still pending: independent labeled efficacy, empirical paired AWID/PCAP feature parity, real adapter/Npcap/monitor-mode/capture capability, dashboard UI, Live/Replay and automatic alert aggregation. No new attack-detection accuracy or home-network suitability is claimed.
- This was the Phase 3 handoff. The user's subsequent Phase 4 instruction supersedes that scope limit; the Phase 4 record follows.

## Phase 4 verification — 2026-12-04

### Previous-phase checks and authorization

- Read AGENTS.md, PROJECT_PLAN.md and PROGRESS.md, inspected the actual Phase 1–3 APIs, then updated the stale Phase 3 scope line to match the user's explicit Phase 4 request. Work remains in the outer extracted root, without `.git`; no Git initialization/commit/push or nested-duplicate changes.
- Pre-change regression baseline: **171 passed, 2 skipped in 47.014 s**. Evidence: `work/phase4_baseline.xml`. Both pickle hashes matched the protected baseline before implementation.
- No new training dataset, independent labeled input or paired real AWID/PCAP was provided. Independent-data gates remain pending. Constructed fixtures never establish attack evidence or detection efficacy.

### Implemented frontend and integration

- Added `backend/app/static/`: Vietnamese HTML5 shell, CSS3 SOC navy/cyan styling, eight modular vanilla-JavaScript routes, local SVG icons/system fonts, responsive sidebar, Dark Mode and persisted Light Mode. No React, TypeScript, Node.js, Vite, frontend build step or new Python dependency.
- Bundled official npm-registry **Chart.js 4.6.2** prebuilt UMD and MIT license locally after verifying package SHA-512 integrity. File checksums/source are recorded in `static/vendor/PROVENANCE.json`. Vendor JS is 212,619 bytes, SHA-256 `3f288f4f26882c26b58931fb586a9b4f30370b5de38d69dc005b0bd05b08e113`. No CDN request is required.
- Dashboard reads actual retained-session totals, class counts, quality states, inference time, job state and storage from REST. Timeline counts completed-session samples, never fabricated live throughput. Empty state is explicit; packet rate remains unavailable without Live. Charts cap at 300 points and are destroyed on route changes.
- Packet Analysis sends the native File as raw XHR bytes to Phase 3 uploads. Actual transport progress is separate from backend analysis progress. CSV/PCAP/PCAPNG validation/extraction/inference remain in the existing backend. UI follows queued/running/complete/failed/cancelled state, offers cancellation request and protected delete confirmation, and shows retained-versus-total detail coverage.
- History supports session/class/quality/source/review-severity/time filters, pagination and detailed uncalibrated scores/coverage. Alerts support deliberate manual review from eligible stored detections and status/severity/note updates. Reports support retained-detail CSV creation, scope, streaming download and deletion confirmation; unsupported PDF controls are absent.
- Settings use persisted API validation for threshold/batch/theme/page size, show real resource limits, preserve dirty form input and report busy/quota/validation errors. Model insights show current new-job settings, actual metadata/hashes/classes, the verified 75-entry mapping/search and original allowlisted training plots. Historical accuracy/F1 are labeled historical, not current-network or independent results.
- Live Monitoring reads actual capture/replay status. Start/Stop are disabled with a Phase 5 explanation; interface/monitor-mode/driver state is unverified, rather than guessed unsupported. No capture, injection, adapter change, replay scheduler, automatic alert policy or simulated live success is implemented.
- WebSocket events are bounded hints for authoritative REST refresh. UI coalesces refreshes, reconnects with 1–30 s backoff, resyncs on reconnect, falls back to polling, suppresses hidden-tab rendering and aborts old-route requests. Bounded tables/toasts/events/responses, reduced motion, keyboard focus, native dialogs and mobile menu cleanup are included.
- Minimal backend additions: same-origin static/root serving, `/api` metadata, read-only `/api/model/insights` and an allowlist for two historical PNG endpoints. Local Host/Origin/CORS protection remains; CSP allows only self-hosted scripts/assets, blocks framing/objects, and permits inline styles needed by Chart.js/dynamic sizing. No model/source filesystem endpoint was added.
- Added `docs/PHASE4_FRONTEND.md`; updated README, plan, AGENTS, backend guide and launcher descriptions. Existing CLI behavior, model artifacts, extraction, sqlite3 quotas and job services are reused.

### Browser UI checks and fixes

Evidence: `work/phase4_ui_checks.json`; screenshots were observed inline in the task transcript. Browser used real loopback Uvicorn, original model and TShark, with isolated runtime `work/phase4-preview`. The default production runtime remains unseeded.

- Visited all eight routes; verified initial empty charts/zero API totals, actual model/schema/PNG content, disabled Live controls, and no normal-operation console errors/warnings on final navigation.
- Uploaded **55 constructed CSV rows**, **5 PCAP frames**, **5 PCAPNG frames**, **2 all-missing CSV rows**, a wrong-link Ethernet fixture and a three-column invalid CSV through the file picker. Compatible jobs completed; all-missing rows had no fabricated class/score; incompatible jobs visibly failed with `wrong_link_type` / `csv_schema`.
- Verified CSV details with genuine model low-confidence outputs, per-class score dialog and disabled alert action for low confidence. No predictions or scores were hardcoded in UI.
- Exercised history pagination **1–25 → 26–50 of 55**, class filtering to an empty result, then session filtering to exactly five PCAPNG rows. Fixed a DOM array-spread bug that had displayed `[object HTMLOptionElement]`; reloaded and verified the fix.
- Created a manual review from an actual non-Normal prediction of a constructed frame. The review title/note explicitly say CONTRACT, not attack evidence. Verified Open → Investigating through the API-backed table. This isolated review is a UI contract check, not a generated security alert or efficacy result.
- Created/downloaded a **55/55-row CSV report** via the UI. Parsed native downloaded file: **20,491 bytes, 55 rows**, SHA-256 `c129335c64f77877cc180825a1601f4b617043ecfd43791256ec7b0809e420f8`; preserved under `work/phase4-report-download.csv`. Opened the delete confirmation and chose Keep; destructive API paths remain covered by regression tests.
- Saved Light Mode, verified it visually and across reload, restored Dark Mode. Saved batch 256 / threshold 0.7 and verified 256 / 70% in Model Insights, then restored defaults 512 / 0.6 / dark / page size 50. Fixed insights to display persisted new-job settings rather than engine defaults.
- Tested 1440×1000 desktop, 390×844 mobile and 768×1024 tablet. Document client/scroll widths matched at 1425/375/753 px respectively (scrollbar excluded); no page-wide horizontal overflow. Verified mobile sidebar focus/Escape, responsive chart dimensions and reset temporary viewport overrides.
- Stopped the owned preview server gracefully: UI retained cached values with an explicit stale-data/error banner and reconnect status. Restarted it: WebSocket/REST restored and the banner cleared automatically. No demo numbers replaced unavailable data.
- Fixed pagehide timer cleanup, standard scroll behavior, dialog focus return, keyboard-accessible scrolling, hidden-sidebar focus handling and strict chart-count validation. Selecting an unsupported file after a valid selection clears the old selection and disables submit; verified in-browser.
- Limits: file-picker path tested, filesystem drag/drop not separately exercised; one Chromium browser, not cross-browser certification. No real capture/hardware/independent traffic test, and browser process RSS was not isolated/measured.

### Final automated verification

- Added **14 Phase 4 tests** for actual HTTP/static MIME delivery, all eight navigation routes, resolved local module/asset graph, vendor integrity/license, CSP/Origin restrictions, traversal/pickle/source blocking, real ordered 75-feature mapping, read-only historical PNGs and no seeded telemetry.
- Final command: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase4-baseline --junitxml=work/phase4_junit.xml`.
- Final result: **185 passed, 2 skipped in 104.85 s**, no warnings/failures/errors. Previous strict combined run also passed in 54.89 s. The two skips remain optional independent-input tests with no supplied data; no skipped acceptance is reported as passed.
- `pip check`: **No broken requirements found**. AST syntax check: **46 Python files**. Protected pickle SHA-256 values still match the original baseline. No training/evaluation-save/model rewrite occurred.

### Measured resources and cleanup

Command: `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --frontend` → **exit 0**. Reused the Phase 3 probe with an optional Phase 4 asset/insights check; latest evidence is `work/phase4_resources.json`, generated runtime/logs under `work/phase4-probes/contract-k0wx9wj3/`. This starts an isolated Uvicorn, checks every local asset byte-for-byte and both plots, verifies the actual 75-entry mapping, analyzes 2,500 constructed CSV rows + 500 PCAP + 500 PCAPNG frames, downloads a report, reconnects WebSocket and shuts down through the private test-control pipe.

| Measurement | Latest actual observation |
|---|---|
| Uvicorn workers / inference threads | 1 / 2 |
| Peak simultaneous server + descendants RSS | 332,525,568 bytes (317.12 MiB), includes TShark/Windows children |
| Peak probe client + server/descendants RSS | 371,027,968 bytes (353.84 MiB) |
| RSS sampling | 20 ms; shorter peaks can be missed |
| Probe wall time | 21.300 s |
| Observed server-tree CPU | 20.125 s; approximately 7.87% whole-machine mean |
| Probe CPU, separate | 6.906 s |
| Health requests during jobs | 69 |
| Health latency median / p95 / max | 16.80 / 225.39 / 420.30 ms |
| Database after graceful shutdown | 2,359,296 bytes (2.25 MiB); WAL=0, SHM=0 |
| Graceful shutdown / remaining child processes | True / 0 |
| Entire local frontend asset directory | 331,445 bytes (323.68 KiB), including Chart.js/license/provenance |
| Project/environment/work excluding existing training data | 524,970,167 bytes (500.65 MiB), includes pre-existing duplicate |
| D: environment | 363,165,684 bytes (346.34 MiB) |
| Work/cache/test/probe snapshot | 133,518,760 bytes (127.33 MiB), below 128 MiB target |
| Existing Wireshark install, separate | 293,415,431 bytes (279.82 MiB) |
| Project + Wireshark snapshot | 818,385,598 bytes (780.47 MiB), below 3 GiB |

These are startup/file-workload measurements, not a sustained Live/full-product/browser-memory guarantee. Sampled CPU for exited descendants can miss the final interval. Browser UI was tested separately; base Python and system driver storage are outside the directory totals. Documentation/report-evidence updates after the probe add only a small amount and are checked in the final storage snapshot.

Final read-only snapshot: `work/phase4_final_checks.json` confirms 185 passed / 2 skipped, final UI files match the HTTP manifest, both pickle hashes unchanged, preview port stopped, no probe child left, production runtime 0 bytes and no `.git`. Work is **133,539,296 bytes (127.35 MiB)** and project excluding training data is **525,003,469 bytes (500.68 MiB)** at that snapshot, still within the resource targets.

An attempted multi-directory cleanup was rejected by automatic approval review with only `blocked by policy`; no broad deletion ran. Used a narrower successful cleanup of three verified task-owned temporary files (downloaded vendor tarball, superseded probe database and one completed pytest quota database). Retained directory structures, XML/JSON results, current probe runtime and user files. Moved the owned browser CONTRACT download from D: root into work/. No user file or nested duplicate was removed.

### Integrity and remaining acceptance

- Latest probe records both protected pickle hashes before/after; they exactly match the baseline. The final read-only check matches too. Original model, feature order, conversions and training metadata are unchanged; no dataset was downloaded.
- **Phase 4 implementation and software acceptance complete.** Owned preview/probe servers are stopped after verification. Start the app with `scripts/run_server.ps1` and open `http://127.0.0.1:8000/`. Production runtime is unseeded; all CONTRACT jobs/reviews exist only in isolated work runtimes.
- Still pending: independent labeled evaluation, paired real AWID/PCAP extraction parity, real adapter/Npcap/monitor-mode capture, genuine Live/Replay and automatic alert aggregation. Stored training metrics and fixture success do not establish modern WPA2/WPA3 or home Wi-Fi efficacy.
- This was the Phase 4 handoff. The user's subsequent Phase 5 instruction supersedes that scope limit; the Phase 5 record follows.

## Phase 5 verification — 2026-12-04

### Previous-phase checks and scope

- Read AGENTS.md, PROJECT_PLAN.md and PROGRESS.md and inspected the existing inference, AWID mapping, analyzer, API/database and frontend. Updated the stale phase authorization to match the user's explicit Phase 5 request. Work stays in the outer extracted root; no `.git`, Git initialization, commits, nested-duplicate edits or new infrastructure.
- Pre-change regression: **185 passed, 2 skipped in 43.81 s**, evidence `work/phase5_baseline.xml`. Both protected pickle SHA-256 values matched the baseline before changes (`work/phase5_artifacts_before.json`). No training, artifact replacement, dataset download, new dependency, capture or driver operation.
- Phase 5 implements Live/Replay software and integration only. Automatic alert aggregation, deduplication, cooldown and automatic severity remain Phase 6; existing deliberate manual review is preserved.

### Live pipeline and diagnostics

- Added read-only interface/tool/Npcap/service/driver evidence and current-mode link-type queries. Discovery never uses `-I`, starts capture or changes an adapter. Unknown capability remains unknown; managed Ethernet link types alone do not prove permanent hardware incapability.
- Start requires an allowlisted interface ID, validated unicast BSSID, explicit network authorization and monitor-mode acknowledgement. A 202 response provides a cancellable session ID before slow diagnostics run in the worker. Known blockers stop before capture. Settings changes and other analysis pipelines are excluded while a stream is active.
- Implemented continuous passive Dumpcap PCAP stdout capture, binary complete-record parsing, a **256-item / 4 MiB** queue, precise application-drop counters, <=128-frame / 2 MiB batches with approximately 0.5-second flush, temporary complete-frame PCAP and the existing TShark/AWID 75-feature extractor. One shared LightGBM instance and two inference threads are reused; no feature fabrication or second model load.
- Only actual decoded 802.11 frames establish a verified path. Ethernet, malformed/truncated frames and incompatible extraction are errors. Missing genuine fields remain NaN; no all-unobserved sample becomes Normal. Score is uncalibrated, not a verified probability of compromise. Optional expected frequency is compared with observed Radiotap frequency; no channel hopping or guessed wrong-channel diagnosis.
- Stop targets the exact current session, terminates the owned child, drains complete records, closes readers/pipes, clears temporary files and confirms/restores prior mode when possible. Partial record tails are counted/discarded without padding. Kernel drops remain unknown. Cleanup/restoration failures are explicit and block subsequent streams rather than report healthy shutdown.
- Rate, actual category/score, quality, queue/drop counters, session status and diagnostic evidence reach the existing bounded WebSocket/REST dashboard. Source frame indices/timestamps and Live provenance are preserved in SQLite/history/report metadata. No automatic security alerts are generated by Phase 5.

### Replay, catalog and storage

- Added a bounded PCAP/PCAPNG source catalog with size/hash/provenance, safe owned paths, upload validation, pagination and active-source pinning. User originals are not moved or modified. SQLite schema v2 adds `replay_sources`; v1 upgrade preserves existing data. Restart retains registered sources, fails interrupted jobs and removes only strictly owned orphan/temp names.
- Replay reads original frame timestamps through the same verified extractor and model, schedules against monotonic time at 0.25–16x, keeps quiet gaps, updates rate to zero during silence, and always emits mode **Replay**. Invalid/non-monotonic timing, changed source identity or late malformed frames fail the session and discard provisional detail. Stop Replay cancels rather than publishes partial successful history.
- Optional Live recording is off by default, capped at 64 MiB and shares the **500 MiB** capture admission budget with sources/active scratch reservations. Recording metadata distinguishes a verified capture path from whether every archived frame was decoded; queue drops prevent the latter claim. Source count is capped at 64. Raw payload is not stored in SQLite or retained by default.
- Existing **200 MiB SQLite including WAL/SHM**, bounded result retention, report/temp budgets and subscriber/event limits remain enforced. Quota failure, stale Stop, active source deletion and competing analysis are explicit errors. One stream pipeline runs at a time; each session is capped at 600 seconds.

### Actual Windows hardware finding

Evidence: `work/phase5_hardware.json`, gathered read-only on this machine; no physical Start, elevation, driver installation, adapter change or packet capture was performed.

| Observation | Actual result |
|---|---|
| Existing capture tools | `D:\Wireshark\tshark.exe` / `dumpcap.exe`, version 5.0.0 |
| Capture interface inventory | 6 interfaces |
| Selected Wi-Fi adapter | Wi-Fi 2, Intel(R) Wi-Fi 6 AX201 160MHz |
| Driver | Intel 23.120.0.3, Native Wi-Fi Driver |
| Npcap | Service running, DLL present, AdminOnly=0 |
| Npcap raw 802.11 setting | **Dot11Support=0 — disabled** |
| WlanHelper reported modes / current mode | **managed / managed** |
| Dumpcap `-L`, without changing mode | **EN10MB, DOCSIS** |
| Actual decoded frames from adapter | **Not observed; Live hardware acceptance blocked** |

The immediate known configuration blocker is disabled Npcap raw 802.11. The current driver/mode report is also a blocker; it does not establish what a reconfigured/replaced driver or adapter could support. A separately approved Npcap raw-802.11 installation/configuration step, followed by another capability check, is required. If the stack still lacks monitor capture, use a compatible adapter/driver or supplementary Linux path. No mandatory VMware/Kali and no simulated successful Live fallback. The application never changes registry/installs a driver/elevates itself.

### Browser UI verification

- Used real local Uvicorn, TShark and the original model with isolated `work/phase5-preview`. Evidence: `work/phase5_ui_checks.json`; screenshots observed inline. Default production runtime remains unseeded.
- Actual interface inventory and Wi-Fi 2 diagnostics showed the raw-802.11/managed-mode blockers and disabled Live Start. No physical capture was attempted.
- Uploaded explicitly constructed **CONTRACT.pcap (413 bytes / 5 frames)** and **CONTRACT-long.pcap (7,804 bytes / 100 frames)** through the file picker. Source registration returned 201. A five-frame Replay completed with actual model outputs, timestamps, class/score and REPLAY provenance; these labels are not attack ground truth.
- Stopped two running Replays, including a long 0.25x session after ten processed samples. Provisional rows were removed from successful history. Verified active-session chart labels, source/speed controls disabled during execution, and Settings Save disabled while a stream is active.
- Dashboard displayed active Replay separately from completed-history totals and left Live packet rate unavailable. Observed a zero rate during a quiet timestamp window. History filters returned **0 Live rows / 5 Replay rows**; no obsolete unimplemented notice.
- Fixed stray Dashboard `null` text and a nested source-table grid overflow. Final document client/scroll widths matched: **1265/1265 px** at native 1280x720, **375/375 px** at 390x844. Restored the temporary viewport override. Normal-operation console errors/warnings: none.
- Closed the temporary tab and stopped the owned preview server; Uvicorn reported application shutdown complete. Limits: one Chromium browser, no separate browser RSS measurement, no genuine recorded network input or physical Live acceptance.

### Final automated checks

- Added **29 Phase 5 contract cases** covering byte/item queue bounds and drops, complete-frame pipe handling, wrong link/truncation/channel/no-traffic errors, actual TShark/model PCAP and PCAPNG Replay, Live-pipe test doubles, recording metadata/report provenance, explicit Start authorization, stale Stop and exclusivity, cancellation during tool/capability preflight, source identity/pinning/quota/restart, v1 migration, late-error rollback, timestamp regression, quiet-gap rate and failed-restoration health/cleanup.
- Full strict command: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase5-tests --junitxml=work/phase5_junit.xml`.
- Final result: **214 passed, 2 skipped in 96.70 s**, zero failures/errors/warnings. The two skipped independent-input gates remain pending because no suitable user data was supplied. Capture-process fixtures are explicitly CONTRACT-only, never evidence of hardware success or real attacks.
- `pip check`: **No broken requirements found**. AST parsing: **52 Python files**. Both supplied pickle hashes still equal the baseline; the final read-only checks record them again. No model/training artifact writes.

### Measured resources and cleanup

Command: `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --frontend --streaming` -> **exit 0**. Evidence: `work/phase5_resources.json`; latest isolated runtime/logs `work/phase5-probes/contract-5p1i43rf/`. Reused the earlier probe with optional Phase 5 checks; default legacy probe behavior is preserved.

The workload used actual loopback HTTP/WebSocket, all local assets/75 mapping entries/two historical plots, original model and TShark: **2,500 constructed CSV rows + 500 PCAP + 500 PCAPNG frames**, then **500-frame timestamped Replay**, report export and graceful shutdown. No capture Start or adapter operation exists in the probe. All inputs are constructed contracts, not independent traffic or efficacy measurements.

| Measurement | Latest actual observation |
|---|---|
| Uvicorn workers / inference threads | 1 / 2 |
| Peak server + descendants RSS | 326,197,248 bytes (**311.09 MiB**), includes TShark children |
| Peak probe client + server/descendants RSS | 365,105,152 bytes (348.19 MiB) |
| Sampling interval | 20 ms; shorter peaks can be missed |
| Probe wall time | 13.117 s |
| Observed server-tree CPU | 10.891 s, approximately 6.92% whole-machine mean |
| Probe client CPU, separate | 3.563 s |
| Health requests during workload | 59 |
| Health latency median / p95 / max | 9.72 / 80.50 / 112.00 ms |
| SQLite after shutdown | 2,699,264 bytes (2.57 MiB); WAL=0, SHM=0 |
| Graceful shutdown / remaining children | True / 0 |
| Local frontend asset directory | 348,824 bytes, including Chart.js/license/provenance |
| Project/environment/work excluding existing training data | 522,682,094 bytes (498.47 MiB), includes pre-existing duplicate |
| D: environment | 363,165,684 bytes (346.34 MiB), no new dependency installation |
| Work/cache/test/probe snapshot | 131,098,816 bytes (125.03 MiB), below 128 MiB target |
| Existing Wireshark, counted separately | 293,415,431 bytes (279.82 MiB) |
| Project + existing Wireshark | 816,097,525 bytes (778.29 MiB), below 3 GiB at this snapshot |

CPU sampling may miss the last interval of exited children. These observations cover startup, file analysis and constructed Replay, **not sustained physical Live, browser memory or a whole-product performance guarantee**. Base Python/system driver storage is outside these directory totals. Actual hardware Live RSS/latency/drop performance remains unmeasured.

To bound accumulated development scratch, removed **287 verified task-owned SQLite/empty-WAL/known-size-SHM files totaling 24,248,320 bytes** from completed pytest runs and one superseded Phase 5 probe. Paths, Sentinel application ID and sidecar sizes were checked; no recursive directory delete or original-data deletion. An initial guard stopped at existing sidecars after two files; those two removals are included in the final audit, and the remaining explicit plan was validated before cleanup. XML/JSON/logs, fixture sources, directory structures and the latest probe runtime remain. Evidence: `work/phase5_cleanup.json`.

### Integrity and remaining acceptance

- Both protected model/feature SHA-256 values match the initial baseline before tests, after the final probe and in `work/phase5_final_checks.json`. Final checks also verify static HTTP-manifest checksums, storage, stopped preview port, zero remaining probe children, no `.git` and production runtime 0 bytes.
- **Phase 5 software is implemented and verified within the stated contract scope. Physical Live acceptance remains blocked**, with exact read-only Windows evidence above. No hardware limitation is hidden behind Replay or test data. Replay on real previously recorded traffic still awaits a compatible user-supplied capture.
- Independent labeled efficacy and paired real AWID/PCAP feature parity remain pending. No new accuracy, recall, F1, attack evidence, WPA2/WPA3/home-network suitability or successful Live claim follows from fixture outputs or historical metrics.
- Usage and remedies: `docs/PHASE5_MONITORING.md`. Start the app with `scripts/run_server.ps1`, then open `http://127.0.0.1:8000/#/live`. Merely starting the server does not capture traffic; the user must choose/authorize a network and Start after hardware requirements are met.
- This was the Phase 5 handoff. The user's subsequent Phase 6 instruction supersedes that scope limit; the Phase 6 record follows.

## Phase 6 verification — 2026-12-04

### Previous-phase checks and authorization

- Read AGENTS.md, PROJECT_PLAN.md and PROGRESS.md and inspected the current inference/extraction, Live/Replay, sqlite3, events, history/review/report APIs and UI. Updated the stale Phase 5 scope to the user's explicit Phase 6 request; only Phase 6 was implemented. Root remains `D:\AnToanMangKhongDay-main`, without `.git`; no Git initialization/commit/push or nested-duplicate modification.
- Pre-change Phase 1–5 regression: **214 passed, 2 skipped in 91.16 s**, evidence `work/phase6_baseline.xml`. Protected SHA-256 recorded in `work/phase6_artifacts_before.json` matches the original baseline table. Existing model, 75-feature mapping, numeric/hex conversions and provenance rules are reused.
- No independent labeled data or compatible independently recorded input was supplied. No training, dataset download, physical capture, adapter change, driver installation or automatic remediation occurred.

### Threat engine and database

- Added a bounded deterministic policy (`core/threat_policy.py`) and transaction adapter (`database/threats.py`). Actual classifier observations reach the policy once, including observations beyond detailed-history retention; inference is not rerun. Normal, low-confidence and insufficient-data outputs do not trigger it. No hardcoded prediction or seeded production event.
- Version `wifi-triage-v1`: predicted non-Normal, score >=0.80, coverage >=0.20; three matching samples in a fixed 10-source-second capture window or 100-row CSV window begin an episode. Subsequent eligible activity merges within session/mode/category until a gap over 30 source seconds or 300 CSV rows. CSV gets no invented timestamps/rate. Invalid/backwards source time is counted and skipped by policy, not retimed. Fixed windows and their boundary limitation are documented.
- Review priority uses actual evidence: low at the minimum threshold, medium at peak >=10 in a window, high only for source-time episodes with peak >=50, mean score >=0.90 and mean coverage >=0.50. CSV is capped at medium. Priority is a heuristic for review, never an attack-confirmation/impact/probability claim. Snapshot preserves the evidence that justified escalation; reviewer overrides remain explicit.
- Schema v3 atomically saves policy state, membership and event changes with observation batches. Migration preserves v1/v2 manual alerts and existing CSV report metadata/files; unknown schemas remain refused. State is bounded to three categories, three pending samples/category and <=12 sample snapshots/event, <=16 KiB event evidence. Full lists are compact; details load on demand. Limits: 1000 retained events and 20 recent actions/event, within existing SQLite budgets.
- Running evidence is **provisional**, successful completion makes it **valid**, error/cancel/restart makes it **invalidated** while preserving snapshot/reason and deleting provisional successful-history detail. Valid means analysis completed, not that an attack was confirmed. Invalidated events are excluded from active/attention counters.
- Open/Investigating/Resolved state, notes and manual priority remain under review control. New eligible activity after resolution is flagged and counted as requiring attention without silently reopening the event. UI acknowledges only the sample count actually shown; later observations remain unreviewed. Quota errors stop analysis explicitly; transaction rollback cannot consume evidence or silently lose an alert.

### History, reports and frontend

- Added literal parameterized text search plus existing source/category/status/severity/time/session filters and pagination for alerts/history. Qualifying stored detections link to their actual event. Unresolved events with effective evidence and jobs with reports remain protected against retention/deletion. Evidence/grouping never invents a sender identity from feat_N or claims multiple sessions are one attack.
- Dashboard and Live/Replay views show real event counts, sample totals, priority, evidence validity, source and current activity. Alerts provide full bounded evidence, source/model checksums, policy thresholds, review controls, action history and defensive guidance. WebSocket uses the existing item/byte-limited coalesced hints; REST remains authoritative. No new frontend runtime/build infrastructure.
- Retained-detection CSV keeps the previous contract. Added event-evidence CSV with category/counts/priority/review/mode/policy/model evidence and guidance; text formula prefixes are neutralized for spreadsheet consumers. Stable creation watermark excludes newly created events after export begins; review values are read page by page, explicitly not a transactional review snapshot.
- Added lazy local ReportLab PDF summaries: original source/checksums/provenance, up to **30 events / 40 pages**, up to three evidence samples/event, review and advice. Metadata exposes included/total counts and truncation. CSV remains available for all events in scope. Missing library/Unicode font returns an honest unavailable status; no renamed/fake PDF.
- Installed only **ReportLab 4.5.1, Pillow 13.0.0 and charset-normalizer 3.5.3** into the existing D: `.venv`; download cache/temp stayed on D:. Updated requirements/lock. Unicode PDF uses existing Windows Arial (Linux DejaVu alternative); no system-font copy, renderer/cloud service, GPU or model change. Product startup does not import ReportLab.
- Added per-category defensive review guidance from primary NIST WLAN/NSA public-wireless guidance, with source links/date and an explicit application-interpretation disclaimer. No automatic response, device blocking, deauthentication or conflation of AWID Injection with SQL injection.
- Updated README, phase scope/plan and older-phase guide notices; added `docs/PHASE6_THREATS.md` with exact thresholds, limitations, APIs, lifecycle, formats and resource limits.

### Browser and PDF checks

Evidence: `work/phase6_ui_checks.json`, `work/phase6_pdf_checks.json`. Real loopback Uvicorn, original estimator and TShark; isolated `work/phase6-preview`. All input files are explicitly **CONTRACT**, constructed bytes never captured or transmitted. Model labels are not ground truth or attack evidence.

- Initial dashboard had zero analysis/events. File-picker upload of **180-frame / 12,984-byte CONTRACT-alerts.pcap** completed and created exactly three prediction episodes with 60 eligible samples each. UI showed category, source, priority and completed-evidence status from real APIs. Saved an Investigating review and an explicit CONTRACT note; reload/filter preserved it.
- Live source filter returned 0; Offline/Flooding search returned the three episodes. No physical Live Start was pressed. Inventory continued to report Npcap raw 802.11 disabled; previous hardware gate is not bypassed.
- Uploaded **60-frame / 4,344-byte CONTRACT-realtime.pcap** as a Replay source. At 0.25x, observed the same provisional event grow **15 -> 33 samples** without page reload while WS was connected. First Replay completed with 60 samples/valid evidence. Second Replay was stopped at **39 samples**; event became invalidated/cancelled, and provisional details disappeared from successful history. The first Stop attempt happened after that first Replay had already completed; a separate active session tested cancellation successfully.
- Dashboard separated 240 completed-history samples from the active Replay snapshot (21 observed then), exposed actual event counts by mode and left Live rate unavailable. History Flooding+Replay search paginated **1–50 -> 51–60 of 60** and showed links to the real event.
- Created and downloaded event CSV through the UI: **18,494 bytes, 3 events / 180 summed eligible samples**; SHA-256 `f495945271b06331b281af3041282b8a8b03f0fb8c4345689e972839b4067f35`. Original-model score/evidence and Offline provenance were preserved. Owned native downloads were moved from D: root into `work/phase6-pdf/`.
- Created/downloaded **88,730-byte, four-page A4 PDF**, rendered every page with bundled Poppler and visually inspected all four. Vietnamese glyphs, wrapping, margins, source hashes, evidence/advice and page footers were readable with no clipping/overlap. Bundled pypdf independently verified page count/Vietnamese text. No rendering package was added to the product beyond ReportLab's required dependencies.
- Final desktop document client/scroll widths **1265/1265 px**; 390x844 mobile **375/375 px**, mobile dialog **320/320 px**. Internal table scrolling remains available. Reset viewport override, verified final readable timestamp/coverage labels after static reload; normal-operation console errors/warnings: none. Screenshots were observed inline; no nonexistent screenshot path is claimed.
- Closed the temporary browser tab. The owned preview command exited with code 1 after interruption; port 8476 and PID8968 were verified stopped, but the tool did not return a shutdown-complete log, so graceful preview shutdown is not asserted. Separate controlled process tests/resource probe verify graceful shutdown and no surviving children. No capture was active.
- Limits: one Chromium browser; browser RSS not isolated/measured; no genuine independent input or physical Live acceptance.

### Final automated verification

- Added **33 Phase 6 contract cases**: no evidence/Normal/low-quality guards; threshold and batch/window boundaries; episode gap/category/session separation; score/coverage priority guards; bounded evidence and duplicate observations; CSV row semantics and invalid clocks; atomic membership/rollback/quota; completion/failure/restart invalidation; continued aggregation after detail retention; lifecycle/override/reviewer acknowledgement and bounded audit; literal search/filter/pagination; genuine legacy v1/v2 review/report migration; CSV/PDF scopes/bytes/capability/truncation and formula safety; actual model/TShark offline/Replay plus explicitly labeled Live-pipe fixture integration and cleanup.
- Found and fixed unclosed sqlite3 connections in the new migration **test fixture**: a sqlite3 context manager commits but does not close; explicit `closing()` removed ResourceWarnings. Production connections were already explicitly closed.
- An earlier combined run had **246 passed / 1 failed / 2 skipped**: a legacy cancellation fixture exceeded its 300 ms child-start idle deadline on Windows. Kept the actual timeout scenario at 0.3 s / 2 s, but allowed other lifecycle fixtures 3 s idle / 5 s total so they test cancellation/output/cleanup independently of a cold Python launch. Product timeouts were unchanged.
- Final strict command: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase6-tests --junitxml=work/phase6_junit.xml`.
- Final result: **247 passed, 2 skipped in 96.84 s**, no failures/errors/warnings. Evidence: `work/phase6_junit.xml`. Two independent-input gates remain skipped because suitable input is absent; they are not reported as accepted.
- `pip check`: **No broken requirements found**. AST syntax verification covers **57 Python files** under backend/tests/scripts. Both protected pickle hashes match before/after tests/probes and final checks. No training or artifact rewrite.

### Measured CPU, RSS, disk and cleanup

Command: `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --frontend --streaming --threats` -> **exit 0**. Evidence `work/phase6_resources.json`; latest runtime/logs `work/phase6-probes/contract-ya3meu8_/`. Extended the existing opt-in probe, keeping its previous invocation modes.

Actual HTTP/WS workload: original model/TShark; 2500 constructed CSV rows + 500 PCAP + 500 PCAPNG frames, then 500-frame timestamped Replay, actual policy aggregation/review, event CSV/PDF and detection CSV export. Checked local assets byte-for-byte, 75 mapping entries and two historical plots. Source hash `2838a0a068aab9877c2daf2375e5b5f5304030600b4dcbc09dc5a90a8cce6caa`; one Replay event held 100 qualifying actual-model outputs. CSV event report **6,483 bytes**, PDF **84,683 bytes / 2 pages**.

The final probe drains WS while Replay is active and records a hint matching **that Replay job ID, mode=replay and count=1**, evidence provisional. It does not count an older empty-job finalization hint as proof of a policy update. This strengthened the initial probe; both JSON snapshots are retained. No network capture Start is performed.

| Measurement | Final actual observation |
|---|---|
| Uvicorn workers / inference CPU threads | 1 / 2 |
| Peak simultaneous server + descendants RSS | 325,722,112 bytes (**310.63 MiB**), including TShark children |
| Peak probe client + server tree RSS | 364,953,600 bytes (348.05 MiB) |
| Sampling interval | 20 ms; brief peaks may be missed |
| Probe wall time | 19.110 s |
| Observed server-tree CPU | 17.594 s; about 7.67% whole-machine mean |
| Probe CPU, separate | 5.766 s |
| Health requests during workload | 89 |
| Health latency median / p95 / max | 14.99 / 90.35 / 313.82 ms |
| SQLite after shutdown | 2,822,144 bytes (2.69 MiB); WAL=0, SHM=0 |
| Controlled graceful shutdown / remaining children | True / 0 |
| Project/environment/work excluding existing training data | 549,175,382 bytes (523.73 MiB), includes pre-existing duplicate |
| Existing D: environment | 388,692,798 bytes (370.69 MiB) |
| Work/cache/test/probe snapshot | 131,953,931 bytes (125.84 MiB), below 128 MiB target |
| Existing Wireshark installation, separate | 293,415,431 bytes (279.82 MiB) |
| Project + Wireshark snapshot | 842,590,813 bytes (803.56 MiB), below 3 GiB |

Scope is startup/file analysis/constructed Replay/triage/export, **not sustained physical Live, browser memory, all possible files or independent efficacy**. Exited-child CPU sampling can miss the last interval. Base Python, system driver/font storage is outside these directory totals. Documentation/evidence add a small amount after the probe, checked again in the final storage snapshot.

Cleanup audit `work/phase6_cleanup.json`: **198 verified task-owned files / 51,055,357 bytes** removed, consisting of completed Phase 6 pytest SQLite/empty sidecars, three newly downloaded dependency wheel cache bodies, two superseded historical CONTRACT probe DBs and the initial Phase 6 probe DB. Absolute workspace bounds, link/sidecar checks and Sentinel application ID were validated; historical probe jobs were verified CONTRACT-only. No recursive directory deletion, model/data/user-file deletion or default runtime change. Historical XML/JSON/logs/report evidence, fixture inputs and the latest probe DB remain. Unknown test-database fixtures were skipped.

### Integrity and remaining acceptance

- `work/phase6_artifacts_before.json`, `phase6_artifacts_after.json` and `phase6_final_checks.json` record the same protected baseline SHA-256 values. Final checks also verify final asset checksums, 247/2 test result, storage targets, stopped preview/owned probe processes, production runtime 0 bytes and no `.git`.
- **Phase 6 software implementation and verification are complete within this stated scope.** Current real-time transport/aggregation is verified with actual model outputs on constructed file/Replay inputs; Live-pipe tests use explicitly labeled driver/process doubles. They do not establish successful physical Live capture or actual attacks.
- Physical Live acceptance remains blocked by the previously observed Npcap Dot11Support=0 and current adapter/driver managed-only report. Independent labeled evaluation, real recorded-source acceptance and empirical paired AWID/PCAP feature parity remain pending. No new accuracy/recall/F1 or home-Wi-Fi/WPA2/WPA3 efficacy claim.
- Start with `scripts/run_server.ps1`; open `http://127.0.0.1:8000/`. Guide: `docs/PHASE6_THREATS.md`. Production remains unseeded; all CONTRACT data is isolated under work/tests. No Phase 7 or subsequent implementation.


## Phase 7 — Testing, Optimization & Finalization (2026-12-05, Asia/Saigon)

### Authorization, scope and data availability

- User explicitly authorized Phase 7 and confirmed no independent test data beyond the AWID dataset already used. Folded the requested Windows launcher, installation/use documentation and defense demo into Phase 7; older Phase 8 placement does not defer those deliverables. No external publication/driver modification/new release/training was performed.
- Re-read root AGENTS.md, PROJECT_PLAN.md and PROGRESS.md, retained Phases 1–6 and extracted-source/no-.git status. Nested duplicate was read only when checking known test-data paths, never changed. Reused existing D: .venv, TShark/Dumpcap and model; no dependency installation, dataset download, GPU or cloud inference.
- Inventory `work/phase7_data_inventory.json`: root/data/AWID-CLS-R-Tst.csv, its archive, DATASET.tar.gz and saved_models/preprocessed_data.joblib absent; nested test/cache locations also absent. User confirms independent input absent. `work/phase7_awid_test_evaluation.json` records **not_run / input_unavailable / metrics=null**, matching hashes before/after. This is not a passed evaluation. Historical saved accuracy/macro-F1 remain historical metadata.

### Changes delivered

- Added bounded monotonic pipeline latency measurements (last 512 actual samples for median/p95; count/min/mean/max over all measured observations). Replay measures scheduler release -> prediction/store, with separate scheduling lag; Live measures complete Dumpcap pipe record -> prediction/store. Persisted summary and real frontend show measured counts/scope. Negative/nonfinite timing is counted as invalid, never silently clamped into a fabricated zero.
- Kept classifier scores, classes, thresholds/policy, feature order and conversion unchanged. Latency excludes driver/radio and policy evidence-collection windows; a source timestamp from an old file is never subtracted from the current wall clock.
- Hardened local Host to exact configured loopback/port, rejected duplicate Host/Origin/Content-Length, kept Fetch-Site/body/concurrency/WS guards. Added no-store for API and frame-deny, same-origin resource, Permissions-Policy headers including rejected requests. CSP/local assets/shell=False/parameterized SQLite remain. No public exposure/auth service or heavy security stack.
- Managed storage now rejects Windows junctions as well as symlinks. Tested a real Windows junction under isolated work; target content remained intact after removing only the link entry. No recursive target deletion.
- Added root **start.bat**, CRLF/quoted paths, existing .venv/model presence checks, D: temp/cache, two inference thread environment limits, no install/train/capture. `serve.py` optionally opens the local dashboard only after this server is ready; --no-browser works for automation. Caught normal Python3.13/Uvicorn KeyboardInterrupt re-raise after cleanup, removing misleading Ctrl+C traceback. No shutdown HTTP endpoint added.
- Added `scripts/evaluate_input.py`: bounded existing analyzer/engine, optional known AWID Test path, labeled confusion/per-class/binary error metrics, coverage and explicit declared provenance, before/after hashes, no overwrite. Input missing/no labels/insufficient stays explicit. User-declared independence is not automatically verified; PCAP cannot manufacture classifier ground truth. No empirical paired-parity verifier is falsely claimed.
- Added opt-in `scripts/prepare_demo.py --contract`: tiny isolated CSV/PCAP/PCAPNG/missing/malformed/Ethernet fixtures plus hash manifest under work/demo-contract, never transmitted/captured/seeded into production. These are software examples, not attacks, independent data or efficacy results. Re-running refuses changed existing files.
- Added read-only installed dependency inventory/opt-in OSV advisory script; extended existing verify_phase3.py with --contract --finalize (24,000-row CSV, measured Replay latency and three cycles), preserving older flags/private controlled child shutdown.
- Updated authorization/plan, README and requirements comment (versions unchanged). Added docs/INSTALL_WINDOWS.md, USER_GUIDE.md, DEMO_DEFENSE.md, INDEPENDENT_VALIDATION.md and FINAL_STATUS.md; existing feature/phase guides stay available. Documentation explains 8 routes, error/quota behavior, startup/Stop, report limits, latency boundaries and how to add future independent evidence.

### Automated tests, fixes and reproducibility

- Pre-change baseline: **247 passed, 2 skipped in 128.57 s**, warnings-as-errors; `work/phase7_baseline.xml`.
- Initial targeted combined run: **85 passed, 1 failed**. New timing test and first extended resource script used `job_id` instead of the existing streaming contract's `session_id`. Corrected only verification callers, not the API. Initial failed resource JSON remains `work/phase7_resources_initial_failed.json`; it is not presented as successful evidence.
- After that fix, **17 targeted passed**; first full run **264 passed, 2 skipped in 190.26 s**, XML preserved as `work/phase7_junit_before_launcher_fix.xml`. Physical start.bat Ctrl+C then exposed the cosmetic traceback described above; added the meaningful signal-path regression. Targeted finalization after fix: **18 passed in 8.63 s**.
- **Final full strict suite: 265 passed, 2 skipped in 133.27 s**, no failures/errors/warnings. Command: `.\.venv\Scripts\python.exe -B -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase7-tests --junitxml=work/phase7_junit.xml`.
- The 18 new parametrized finalization cases cover bounded/invalid timing statistics, real model/TShark Replay and summary persistence, exact local-host/header/error contracts, actual native junction rejection, missing/evaluable CONTRACT CLI inputs/no-overwrite/artifact integrity, batch help from another working directory and missing .venv under a spaced path, and handled Ctrl+C without traceback.
- Existing suites cover one-time model/classes/75 feature/preprocess/CLI parity, CSV/captures/ambiguity/truncation, quotas/admission/concurrency/cancel/cleanup, recovery/DB migrations, WS reconnect/origin, automatic alert policy/lifecycle/evidence/retention, report/PDF/formula safety and local frontend asset graph. Test doubles remain explicit contract tests, not Live/attack efficacy.
- Two skipped real-input gates remain skipped because WIFI_SENTINEL_TEST_CSV and WIFI_SENTINEL_TEST_PCAP are not provided. No fabricated pass/accuracy/recall/F1. `pip check`: No broken requirements found. AST parsed **63 Python files** in backend/tests/scripts.

### Actual browser, report and launcher checks

Evidence: `work/phase7_ui_checks.json`, `work/phase7_verification.json`, `work/phase7-pdf/`. One Chromium browser, actual loopback Uvicorn/shared model/TShark; isolated work/phase7-preview and work/phase7-launcher. No production seed or physical network capture.

- Visited all eight routes. Empty dashboard showed zero evidence. Settings save/persist/discard/reload, threshold/batch/page size, Light and Dark worked; restored configured dark/0.6/128/50 in isolated preview. Model metadata/hashes/classes/75 mappings and two historical plots labeled historical; feature search feat_153 returned data.len, unmatched term showed no match and clear restored entries.
- File chooser/select/clear/schema selector worked. Missing CSV: five insufficient, zero classified, no fake Normal/score. Malformed CSV failed csv_schema; Ethernet PCAP failed wrong_link_type with 0 predictions. Actual PCAPNG completed 300 frames. Additional valid 120-row CSV completed all rows: model returned Injection with about 57.6% score, visibly low confidence; no forced alert or ground-truth claim.
- Interface discovery returned six; Wi-Fi2 diagnostic dialog displayed the real raw-disabled/managed-only blockers and EN10MB/DOCSIS. Start/Stop physical Live were never pressed; blocked Start remained disabled. Changing/authorizing an adapter/network is outside this task.
- Uploaded timestamped 23,364-byte CONTRACT Replay source. At 0.25x, observed data/rate/predictions/latency via WS; Stop cancelled at **73 frames**, event **15 samples** became invalidated, successful-history detail disappeared. At 16x a separate Replay completed **300 frames**, yielding one **60-sample** automatic prediction episode with valid completed evidence (not attack confirmation).
- History CONTRACT+Replay+Flooding search returned **60**, pagination **1–50 -> 51–60**, previous/reset worked. Live-only alert filter returned zero. Opened real event, saved Investigating plus explicit CONTRACT note and reopened to verify persisted action audit/review. Dashboard at that observation separated **605 completed / 600 classified / 5 insufficient**, **1 current attention event**, **0 Live** and an invalidated historical event; later extra CSV adds 120 to that isolated history.
- Created/downloaded event CSV **6,494 bytes / one event** and PDF **84,699 bytes / two pages**. PDF SHA-256 `98d94eb444a8e6c0ca974820fee03747a5eb81767cf6199f2c116f112313de12`. Used bundled pypdf for page/text verification and bundled Poppler to render **both pages**; visually inspected Vietnamese glyphs, margins, wrapping, evidence/advice/provenance/footer, no clipping or overlap. Owned browser downloads moved from D: root into work/phase7-pdf, no new runtime renderer installation.
- Reports type filter, create/cancel and download worked. Opened job/report delete confirmation and chose Keep; actual delete/conflict/protection paths are tested by isolated API tests. Upload-abort UI interval is too brief on loopback for reliable manual timing; cancellation/disconnect/error paths have automated coverage. Do not equate this matrix with exhaustive manual testing of every combination.
- Desktop client/scroll widths **1265/1265 px**, mobile 390x844 **375/375**, tablet 768x1024 **753/753**, mobile dialog **320/320**. Menu open/Escape close and focus behavior observed; no document horizontal overflow. Internal tables scroll. Reset viewport overrides, closed all owned tabs. Normal-operation console error/warn list empty; expected disconnect errors belong only to outage tests.
- Private preview stopped gracefully exit0, restarted with persisted data/review and showed honest backend-outage banner/REST recovery. Separate actual start.bat launched from cwd D:/ at port8478 with isolated runtime and --no-browser. **The same browser tab automatically reconnected WebSocket after launcher stop/start without reload**, Events connected; REST authoritative. `--help`/path errors also automated.
- Actual start.bat server PID8784 reported Application shutdown complete and Finished server process then handled Ctrl+C with no traceback. Windows/cmd still asks Terminate batch job (Y/N)?; PTY wrapper returned **exit1 due keyboard interruption** even after cleanup. This limitation is documented; no zero-exit launcher shutdown is claimed. Controlled resource child independently verifies graceful exit0 and no children.

### Final measured resources and latency

Final command `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --finalize` exited0; `work/phase7_resources.json`. Prior successful run with concurrent tests/UI remains `phase7_resources_with_parallel_QA.json`, excluded from final ordinary-workload numbers. Browser/other pytest servers were stopped for the final probe.

Workload: original model/TShark; **24,000 constructed CSV rows**, **500 PCAP + 500 PCAPNG** frames, **3 x 500 timestamped Replay frames at 2x**, actual alert aggregation/review/event CSV/PDF/detail export, static/model images and API/WS. No observed traffic, attack labels, physical capture or independent efficacy.

| Measurement | Actual final observation |
|---|---|
| Server workers / inference threads | 1 / 2 |
| Peak server + descendants RSS, including TShark | 337,559,552 bytes (**321.92 MiB**) |
| Peak including probe client | 382,603,264 bytes (364.88 MiB) |
| Sampling / wall duration | 20 ms / 31.911 s |
| Sampled server-tree CPU | 30.141 CPU s; 7.87% whole-machine mean; probe separately 7.891 CPU s |
| Health during workload | 140 requests; median **30.30 ms**, p95 **125.44 ms**, max **146.52 ms** |
| CSV submit -> terminal | 12.796 s for 24,000 rows; retained20,000/omitted4,000 details explicit, summary24,000 |
| PCAP / PCAPNG submit -> terminal | 3.948 / 0.585 s for 500 frames each; cold/warm TShark difference, not format benchmark |
| SQLite after shutdown incl sidecars | 15,032,320 bytes (**14.34 MiB**), WAL=0/SHM=0 |
| Controlled shutdown / child processes | Graceful True / 0 remaining / error=null |
| Project/env/work snapshot excluding data | 522,163,586 bytes (497.97 MiB), includes existing nested duplicate |
| D: .venv / work snapshot | 388,692,798 / 104,685,439 bytes (370.69 / 99.84 MiB) |
| Existing Wireshark separate | 293,415,431 bytes (279.82 MiB) |
| Project + Wireshark snapshot | **815,579,017 bytes / 777.80 MiB**, under3GiB; final docs/check snapshot in phase7_final_checks.json |

- Replay scheduler release -> prediction mean, per500-frame cycle: **284.62 / 294.05 / 294.65 ms**. Release -> persisted result mean **306.19 / 332.85 / 386.34 ms**, recent p95 **564.41 / 564.91 / 776.58 ms**, all actual500 samples/cycle, no invalid measurements. Definitions are exposed in JSON/UI; 512 recent quantile cap.
- Start request -> first nonempty policy hint matching this exact Replay job/mode: **1002.34 ms**. Includes startup, evidence accumulation, publication and client polling; not attack-onset/radio detection latency. Physical Live timing is unmeasured. No claim based on old source timestamp or screenshot's speculative sub-ms inference estimates.
- Idle server-tree RSS after cycles: **211,177,472 -> 216,195,072 -> 216,375,296 bytes**. Initial growth then small cycle2–3 change observed, not proof of no long-run leak. Scope is about32 seconds; brief peaks/exited-child CPU intervals can be missed, browser/base-Python/driver/font storage not part of directory/RSS totals. No sustained physical Live or all-file/worst-case acceptance.

### Security, cleanup, integrity and remaining gates

- Installed dependency advisory check `work/phase7_dependency_audit.json`: OSV complete query of **41 public distribution names/versions**, **0 published matches** at timestamp. No source/model/capture transmitted, no install/update; not a pentest or proof of absence of vulnerabilities. Local guard/path tests supplement it. LAN authentication/TLS/multiuser deployment remains outside the loopback product's scope.
- Cleanup `work/phase7_cleanup.json`: initial **157 files / 99,677,140 bytes** of verified task-owned closed pytest Sentinel DBs/empty sidecars, superseded failed CONTRACT probe DB and three verified wheel download cache bodies (SciPy/Pandas/NumPy). Absolute work bounds, no-link checks, SQLite APPID/closed WAL and CONTRACT-only probe jobs validated. Unknown DB skipped. No recursive directory deletion, installed package/user dataset/model/nested/default-runtime deletion. Final test-only cleanup and storage snapshot are recorded separately below.
- Default runtime was already initialized during Phase7's early app checks: **0 sessions/jobs/detections/alerts/reports/replay sources**, only settings/model metadata plus marker/lock/empty sidecars. This is about180 KiB, **not zero bytes**; no CONTRACT history was seeded there and it is preserved.
- Both model artifact SHA-256 remain the protected baseline before/after tests/probes; no call to training main/evaluate_and_save. Phase7 before/after/final snapshots saved under work. Source has no .git; no git-status/commit/push claimed. Owned browser/preview/launcher/probe processes and ports are stopped; no capture started.
- **Phase 7 requested software work is complete within these measured/explicitly scoped checks.** Physical Live gate remains blocked: Npcap running but Dot11Support=0, Wi-Fi2 Intel AX201160MHz driver23.120.0.3/current managed only, EN10MB/DOCSIS/channel52; exact blockers npcap_dot11_disabled/monitor_unsupported. This is a current driver/config report, not proof of permanent hardware incapability. No driver/mode/channel changes performed.
- **Still pending:** AWID Test re-evaluation (file unavailable); independent labeled efficacy/false alarms/misses; empirical same-frame real PCAP/AWID feature parity; compatible physical Live Start/Stop/restore/drop/radio latency and long-run resource/modern WPA2/WPA3/home-network acceptance. No independent metrics invented. Future procedure and safe CLI in docs/INDEPENDENT_VALIDATION.md; normal run via start.bat, eight-page user guide and defense scenario delivered.


### Final storage/process/evidence snapshot

- `work/phase7_final_checks.json` verifies final XML **265 passed / 2 skipped / 0 error / 0 failure**, unchanged model/feature hashes, **63 Python AST parses**, served asset hashes match the successful resource probe, and no .git.
- Final test-only cleanup: **87 verified closed task-owned files / 14,798,848 bytes**, one unknown SQLite fixture skipped. Combined with initial cleanup: **244 files / 114,475,988 bytes**; no directory recursion deletion, default runtime, model, data or nested changes. XML/JSON/reports/logs and latest successful probe runtimes retained.
- Final folder snapshot after documentation: project excluding training data **522,337,015 bytes (498.14 MiB)**; existing Wireshark **293,415,431 bytes**; combined **815,752,446 bytes (777.96 MiB)**, under3GiB. Work **104,829,046 bytes (99.97 MiB)**, under128MiB; existing .venv370.69MiB. Later evidence/doc text adds only a few KiB and is rechecked.
- Default runtime **184,388 bytes**, all six user-data entity counts0. Preserved model/settings metadata, marker/lock/empty sidecars; do not describe it as zero-byte runtime.
- Ports **8000/8476/8477/8478 closed**, owned server processes **0**; all temporary browser tabs closed/viewport reset. The app is intentionally stopped after QA; launch start.bat to use it.
- Requested Phase7 software finalization, README/install/use/demo and future independent-data guide delivered. Remaining gates are data/hardware acceptance listed above, not hidden work or fake test passes.


## Final Audit & Acceptance Testing — 2026-12-05 (Asia/Saigon)

### Scope, preservation and fresh hardware

- Read attached audit request, AGENTS/plan/progress and relevant source; root only, no.git/no git-status success/commit/push. Snapshot100 relevant source files + two artifact hashes in work/audit_before.json. Reused D:.venv, no dependency install/removal, no dataset/training/model rewrite, no OS/driver/Registry/network mutation.
- User has installed/enabled raw support since Phase7. Fresh read-only **8 interfaces / Dumpcap-TShark5.0.0 / Npcap1.90 / Dot11Support=true / AdminOnly=false / service running / DLL present**. Wpcap DLL/libpcap1.10.7 is not misreported as Npcap version. AX201160MHz driver23.120.0.3/current managed/channel52/EN10MB-DOCSIS; remaining blocker monitor_unsupported. Old raw-disabled snapshots retained as historical evidence. Physical Live not started or accepted.
- Default runtime read-only inventory:0 sessions/jobs/detections/alerts/reports/replay sources,0 CONTRACT filename jobs; model/settings metadata retained,184388 bytes. Isolated work/audit-preview and other audit runtimes only; no production mock seed or user data removal.

### Executed tests and demonstrated fixes

- Baseline **265 passed,2 skipped,110.46s**: work/audit_baseline.xml. Added initial repros: **4 failed,2 passed,12.03s**, audit_repro.xml. These fail results are preserved.
- Found/fixed four issues: stale capability data after Refresh; unbounded retired-USB capability cache; adapter restoration before any child was spawned (quota failure/Popen failure); UI Refresh kept selection but cleared capability without reprobe. Last UI issue found in source path and verified after fix in real browser; do not claim a pre-fix browser repro that wasn't run.
- Cache now invalidates per inventory generation under lock, bounded to current max32 entries; concurrent retired probe cannot repopulate. Tests include41 hotplug IDs and in-flight refresh. Start/Stop cleanup restores only selected GUID after child exists and monitor was requested; not_activated/not_requested states never set mode. Mock USB child failure discards provisional results and closes readers; no physical removal claim.
- Added actual once-per-engine artifact load timing/count (not estimated), and --audit stage/idle/startup resource extension to existing probe. No prediction/weight/order/threshold/policy algorithm change. Generic adapter selection preserved, no Intel/Wi-Fi2 hardcode.
- Targeted after fixes: **82 passed,1 data skip,65.56s**, audit_targeted.xml. Final strict suite **274 passed,2 skipped,118.60s**, audit_junit.xml,0 failures/errors/warnings.276 cases total; two skips require supplied real CSV/PCAP. Nine new audit cases cover refresh/cache/race/selected-GUID/no-child/no-I/USB-child error/once-loading+metadata.64 Python AST parses and pip check clean.
- Actual model load confirms75 ordered features/classes0–3, booster1000 trees/250 iterations matches training_meta. Actual TShark registry/version probe passes75 required field columns,6/6 cached publisher/old-modern dissector source hashes match schema manifest. Conversion/units/missing/error/CLI parity covered by executed regression. Empirical real same-frame paired mapping still blocked, not passed by source integrity.
- No AWID Test file found at known project paths; audit_awid_test_evaluation.json explicitly not_run/input_unavailable/metrics=null and unchanged hashes. No new accuracy/F1/FPR/FNR. Independent input absent. Original training source test_bad_cols can affect valid_cols/X_train based on Test parsing; methodology risk recorded, not quantified or changed/retrained.

### Browser and report acceptance

Evidence work/audit_ui_checks.json, audit_ui_snapshot.json, audit_pdf_checks.json and audit-pdf/. Actual browser/loopback backend/model/TShark on **existing CONTRACT fixtures** only, not observed traffic, attacks or efficacy. No new fake dataset was generated for product/demo.

- All8 pages visited, empty Dashboard0 then real API counts from test jobs, Settings Save/Discard/Reload, Dark/Light, batch128, native range validation rejected threshold1.2. Model search feat_153 returned data.len; old training charts/metrics labeled historical.
- Live selector8 interfaces, real raw-enabled/current managed-only diagnostic. Refresh preserves Wi-Fi2 and reprobes without reselection; hardware Start stayed blocked/unpressed. No adapter or driver change.
- File chooser/clear, actual PCAPNG300 frames complete; existing CSV fixture5000 rows complete with5000 low-confidence predictions. Two late cancel attempts were already terminal (first returned honest job-finished conflict); immediate same-call cancel succeeded at512 samples/0 retained. Don't count late attempts as successful cancellation.
- Replay0.25x observed WS-driven Dashboard at84 samples/~4.991pps, provisional17-sample event; Stop cancelled120 samples/24-sample event invalidated/0 detail. Replay16x completed300, one60-sample valid event. History CONTRACT+Replay+Flooding1–50→51–60/60, previous/reset; Live alert filter0/reset.
- Review Investigating, High override then use-policy reset persisted/audited. Stored XSS probe string <img src=x onerror=alert(1)> remained literal, dialog0 injected img; no normal-operation console warn/error.
- PDF UI created/downloaded **84730 bytes/2 pages**, SHA256732a6aff4f3723559cf33252056035dc2355534b02c92a1ac6cb0701315acb86. Bundled pypdf text/page checks and bundled Poppler render; **both pages visually inspected**: Unicode, margins, wrapping, provenance/guidance/footer correct, literal XSS note rendered as text. CSV UI downloaded6514 bytes/1 event. Type filter/create cancel/delete-confirmation Keep branch worked; actual permanent deletes covered by isolated API tests, not claimed manual browser execution.
- Desktop1265/1265 and mobile375/375 document client/scroll widths; mobile menu/Escape aria-expanded=false; viewport reset. Same tab showed honest outage/retry while server stopped, then recovered Backend ready/Events connected without reload and5600 completed-history rows retained. All owned tabs closed, two controlled preview stops exit0; production untouched.
- Actual start.bat from cwd D:/ served port8480/healthok (PID13596). Duplicate serve at same port/different runtime (PID4548) returned WinError10048/exit1 and clean shutdown; original server remained healthy. Original Ctrl+C logged shutdown complete/no traceback; cmd/PTY still interruption exit1/prompt. Same-runtime locks and launcher-help/missing-env paths in tests. No zero-exit launcher assertion; probe child separately clean exit0.

### Resource/latency measurement

Command: `.\.venv\Scripts\python.exe -B scripts/verify_phase3.py --contract --audit` ->exit0, audit_resources.json/audit_probe_console.json. Browser/pytest/preview servers stopped for measurement. Workload24000 CSV +500 PCAP +500 PCAPNG +3×500 Replay, actual model/TShark/HTTP/WS/triage/review/CSV/PDF; no physical network capture/efficacy.

- Startup first healthy response **3.185s**; artifact hashing/deserialization/schema/config **104.97ms**, successful load_count1, excludes Python/import/web startup.
- Server-tree peak incl TShark **337866752 bytes/322.21MiB**; startup peak208.70MiB, idle-before187.87MiB, idle-after207.92MiB. Detailed CSV/PCAP/Replay stage RSS/CPU in JSON/FINAL_AUDIT. Requested sampling20ms can miss brief peaks and slip scheduling; stage CPU deltas can cross a sample boundary.
- Wall37.306s; observed CPU28.609CPU-s, mean6.39% whole-machine normalized12 logical CPUs. Idle-before/after0.104%/0.233%, includes health polling5Hz for5s, not zero-request idle.181 health requests median22.26/p95104.49/max141.99ms.
- CSV24000 analysis10.159s/2362.43samples/s; PCAP500 3.014s/165.91samples/s; PCAPNG500 0.348s/1436.55samples/s. First PCAP pays cold registry probe, no format-superiority claim. Model-only batch-sum means~0.0693/0.1052/0.1059ms per sample exclude preprocessing/extraction/store.
- Three Replay cycles scheduler release→prediction means287.32/288.77/279.39ms; release→store307.30/306.60/297.81ms, p95563.85/565.74/554.86ms;500 actual samples/cycle, invalid0. Start→matching nonempty policy WS hint1550.95ms includes startup/evidence/publish/client polling, **not radio/attack-onset latency**. Live instrumentation exists but physical latency unmeasured; kernel drops null.
- Probe clean shutdownTrue/error=null/0 remaining children; DB15036416 bytes/14.34MiB, sidecars0. Source/test/docs/assets snapshot0.99MiB, model directory13.08MiB, .venv370.69MiB; captures38924/report288563 bytes/uploads0. Detailed disk snapshot after safe cleanup below. Three short cycles and~37s do not prove many-hour leak/stress or browser memory acceptance.

### Handoff/status and safe cleanup

- Wrote FINAL_AUDIT.md with19 requested sections, reproducible evidence links and changed-file manifest (SHA256 against100-file snapshot, no git diff claim). New USER_GUIDE/demo/live/limitations links; DEMO_SCENARIO is canonical A/B, DEMO_DEFENSE a pointer to avoid duplicate/conflicting instructions. README/plan/older-phase headers distinguish current raw-enabled evidence from historical raw-disabled status.
- Acceptance matrix work/audit_acceptance.json: **34 criteria =19 PASS,0 FAIL,6 BLOCKED BY TEST DATA,2 BLOCKED BY HARDWARE,7 NOT TESTED**. This is separate from276 pytest cases, never add the counts. NOT TESTED includes unimplemented CSV Replay/Pause/Resume/sliding/global date-range/editable policy or storage caps, plus many-hour testing. Existing fixed-window/dedup/gap/per-job reports/read-only limits stay accurately documented. No feature falsely marked complete.
- Cleanup only closed newly owned pytest Sentinel SQLite/empty sidecars, with absolute work-root/link/application_id/empty-WAL checks. No recursive delete, installed package/dataset/model/nested/default runtime/user-file deletion. Unknown DB skipped; XML/JSON/logs/latest runtimes and report evidence kept. Before cleanup work152.55MiB exceeded128MiB because completed test DBs; corrected below, not hidden.
- Ready for **conditional software handoff** and permitted demo scope; physical Live/real CSV-PCAP/independent efficacy/paired feature parity remain gated. USB guide gives selected-adapter/driver/raw/frame/permission/BSSID/channel/Start/Stop/removal/cleanup evidence steps, keeps Intel Internet adapter separate. No claim USB alone ensures classification accuracy.

Final cleanup **209 files/34,902,016 bytes**, skipped2 unknown fixtures. Post-cleanup project+Wireshark **836,091,194 bytes (797.36MiB)**; work **125,135,608 bytes (119.34MiB)**, below3GiB/128MiB. Logical regular-file sizes, existing training data/base Python/system drivers/fonts/browser excluded as documented; nested duplicate/evidence included. Model hashes unchanged, default runtime0 data records/184388 bytes, owned port8480 closed. Final after-doc checks in work/audit_final_checks.json.

## User-requested home-connection PCAP — 2026-12-07 (Asia/Saigon)

- User explicitly requested the short passive recording described in chat. Read-only interface diagnostics confirmed Wi-Fi 2 / Intel AX201 connected; current Dumpcap link types remain EN10MB and DOCSIS. Sandbox denied CIM inventory; the same read-only inventory was rerun with user approval. No driver, Registry, channel or adapter-mode change.
- Recorded only Ethernet source/destination matching this machine's selected adapter, promiscuous and monitor modes disabled. Dumpcap bounds: 20 seconds, 1,000 packets, 1,024 kB, 128-byte snapshots, 2 MiB capture buffer; output/temp on D:. No traffic or attacks generated. Snapshot truncation intentionally minimizes retained content; this is a managed-mode input-compatibility recording, not a verified AWID feature source.
- Actual recording: `work/home-wifi-20261207/wifi-nha.pcapng`, **214 packets / 27,496 bytes**; Dumpcap exit0, reported received214/dropped0, elapsed20.168s; capinfos packet timestamp span19.9394612s. TShark decoded **0 WLAN frames** and capinfos identified Ethernet encapsulation.
- Executed the existing application `inspect_capture()` validator against the recorded file: **rejected / wrong_link_type / link type1**. No inference, feature fabrication, attack classification, alerts, product Live session or production database change. This verifies the refusal of an incompatible real input; it does not open the physical802.11 or independent-efficacy acceptance gates.
- Evidence and before/after artifact hashes: `work/home-wifi-20261207/capture-check.json`. Both protected model SHA-256 values match the audit baseline. Capture SHA-256: `0cbe388c3af4d42726debe6d22cc673c17ca9301a7f03f13f643f8cbb955176f`. No application code/dependencies changed or retraining performed. Existing audit RAM/CPU benchmarks remain historical; this short capture was not a new application performance benchmark.


## Live Wi-Fi target autofill — user-authorized usability follow-up, 2026-12-07

- User requested built-in assistance after difficulty finding/typing BSSID. Added read-only Windows Native Wi-Fi current_connection metadata reader and `/api/wifi/connection`; no WlanScan, association/disconnect, mode/channel/driver/Registry changes, elevation or capture. Native ABI/bounds validated, max32 interfaces, client handles/allocations released in finally, one query at a time, cached DLL binding and API thread offload. SSID bytes retain UTF-8/explicit hex provenance; no guessed network or fabricated features.
- Live now reads the connected network on opening, shows its name, fills BSSID, and selects the matching capture interface when appropriate. Multiple connections require named choice. Target-network selection remains independent of capture USB. Read again button, manual BSSID/frequency disclosure and explicit disconnected/denied/unsupported fallback added. Manual edits are preserved by interface Refresh; target change clears old network authorization, and interface change clears mode acknowledgement. No automatic Start or permission checkbox acceptance. Start also requires a valid BSSID and unchanged real hardware gates.
- Actual Native query inside sandbox returned Windows error5; the same user-approved read outside sandbox returned the real connected network/BSSID. Actual isolated backend GET200 returned available/read_only=true/scan_performed=false/capture_verified=false. Native Edge AX + displayed screenshot verified initial named selection, BSSID autofill, current interface selected by GUID, collapsed advanced fields, and genuine monitor_unsupported/disabled Start. Further UI clicks were blocked by concurrent user-input protection, so manual/Refresh UI interaction coverage is not claimed (source logic/API contracts tested). IAB browser access was unavailable; no unsupported browser automation was used.
- Added **20 controlled native/API contract cases**, including Unicode/non-UTF8/multiple/disconnected/invalid association/bounded counts/ABI/buffer cleanup/errors/permissions, API origin/method boundaries, concurrency and health responsiveness. They are software fixtures, not traffic or attack evidence. Targeted suite **43 passed in25.34s**. Full **296 cases:293 passed,1 sandbox-blocked fixture failure,2 missing-data skips in125.10s**. Existing junction fixture failed because sandbox forbids PowerShell scripts; user-approved rerun outside sandbox **1 passed in4.93s**, without changing ExecutionPolicy. Reconciled distinct results **294 passed,0 unresolved failures,2 missing-data skips**, not a second all-green full-suite run. All XML evidence preserved; no failed run hidden.
- Twenty real metadata GETs after suite: median **61.55ms**, max **102.63ms**, observed CPU **0.046875CPU-s / 0.293% whole-machine normalized**, server+venv-launcher RSS snapshots **59.14→60.29MiB**. Browser/health/WS polling may contribute. These are short metadata-read/idle-working-set measurements, not inference peaks, long-run leak proof or Live latency. Initial launcher-only measurement was identified as invalid and retained separately; resources.json includes Python server child.
- Cleanup only current-task closed pytest Sentinel DBs/empty sidecars after resolved bounds/reparse/application_id checks: **98 files / 16,465,920 bytes**, unknown database skipped. First attempt removed0 due an open read handle; corrected helper explicitly closes it. No recursive directory deletion, user data/default runtime/model/real capture/nested/dependency deletion. Task evidence folder snapshot **0.30MiB**; no fresh whole-project storage-compliance claim under restricted access.
- Both pickle SHA-256 before/after equal the protected baseline. No training, dataset download, dependency install, fake production event or additional physical capture. README/PROJECT_PLAN/USER_GUIDE/LIVE_MONITORING_GUIDE updated. 70 Python AST parses, changed-doc local links valid. Historical FINAL_AUDIT/benchmarks remain dated; this feature does not open physical802.11/data-efficacy gates.
- Isolated preview server stopped cleanly exit0, port8481 closed, owned server processes0. Preview tab may remain because native tool detected active user input; user browser tabs/server8000 were not closed. Existing backend must be restarted and page reloaded for the new route. Evidence: `work/wifi-autofill-20261207/` (native-read[-usercontext], targeted/full/junction-recheck XML, ui-checks, resources, cleanup, final-checks JSON).


## User-requested project cleanup — 2026-12-07 (Asia/Saigon)

- User explicitly requested removal of unnecessary project files. Inventoried the root, read AGENTS/plan/progress, preserved the nested duplicate, model/dataset/user runtime and every application source/static asset, test, launcher and installed dependency source/binary. No Git initialization, publication, driver/capture/training action or dependency uninstall.
- Removed **5,949 pre-existing regenerable/obsolete files, 222,791,546 bytes (212.47MiB)**: **5,478 Python bytecode files /115,177,374 bytes**, **252 pip download cache files /23,261,148 bytes**, **219 closed CONTRACT-only Sentinel test databases /84,353,024 bytes**. Also removed1,120 empty cache directories. Only bytecode with an existing source file was eligible; sourceless bytecode, DLL/PYD libraries and package metadata were retained.
- Test databases were limited to recognized work/ test/probe/preview roots, verified application_id0x57534649, no nonempty WAL/SHM and no non-CONTRACT job filenames. Unrecognized/user input databases were kept. Protected runtime/ was never eligible. Deletions used a precomputed path/size/mtime/SHA256 manifest, resolved workspace bounds and no redirect/reparse/parent-traversal paths; individual unlink and empty rmdir only, no recursive deletion.
- Read permissions differed between older user-context and newer sandbox-context test folders. User-approved outside-sandbox inventory plus a normal-context read of the two remaining test subtrees completed the plan, without changing ACLs/ownership or forcing access. Only verified candidate files were removed. **8,379 retained source/dependency/model files matched their original content hashes immediately after deletion**. PROJECT_PLAN/PROGRESS were then intentionally updated with this maintenance record.
- Both supplied pickle SHA-256 match before/after cleanup and after verification: wifi_ids_lgbm.pkl96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9; model_features.pkl44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88. Historical schema publisher sources, audit JSON/XML/logs and exported report/PDF evidence kept. Old CONTRACT-only work databases are disposable test runtime, not production history; earlier dated snapshots describe what existed at their capture time.
- Post-cleanup `pip check`: **No broken requirements found**. Executed AI inference/legacy parity, HTTP/frontend-delivery and current-Wi-Fi API contract regression: **78 passed,1 missing-data skip,0 failures/errors in14.11s**. Command: `.\.venv\Scripts\python.exe -B -m pytest -q tests/test_phase1_inference.py tests/test_phase4_frontend.py tests/test_wifi_connection.py -W error -p no:cacheprovider --basetemp work/cleanup-20261207/validation --junitxml work/cleanup-20261207/validation.xml`. No physical capture or independent-efficacy claim. New test/TEMP paths were on D: and PYTHONDONTWRITEBYTECODE prevented cache regeneration;8 fresh verification temp files/306,503 bytes were cleaned afterward, XML retained.
- Storage snapshot following cleanup: project approximately **308.73MiB**, including existing environment, nested copy and retained work evidence; installed .venv **260.84MiB**. Logical regular-file sizes supplemented across read contexts, not NTFS allocated space; later small reports/log entries add a few KiB. Existing D:/Wireshark and base Python/system files were outside cleanup scope. This task measured disk reclamation and software correctness; no new CPU/RSS/Live-performance benchmark or claim that disk-cache removal reduces application RAM.
- Evidence: work/cleanup-20261207/plan-summary.json, plan.json.gz (complete candidate/protected manifest), removed-files.json.gz, result.json, validation.xml and final-checks.json. No model/dataset download or reinstall required. User application/server processes were not stopped.

## User-requested work-folder compaction — 2026-12-07 (Asia/Saigon)

- In response to the remaining visible work/test clutter, archived **2,797 historical files / 21,664,620 bytes** into **work/evidence.zip / 6,257,072 bytes (~5.97 MiB)**, including prior phase/audit/schema-source evidence and cleanup-20261207. CRC verification passed; each original file was matched against its archived size/SHA-256 before individual removal. Removed the archived originals and **4,483 empty directories**, without recursive deletion, ACL changes, capture or dependency installation.
- **work/ now contains only evidence.zip and server-temp/**. The latter is the launcher/application temporary directory. No new cleanup directory, helper script or loose verification report was retained. Historical work paths throughout the documentation are ZIP entries relative to work/; extract only selected evidence back into work/ for investigation. The archive includes its file index and restoration note.
- **tests/ retains 13 Python source files / 156,325 bytes (~153 KiB)**. These are maintained regression tests and shared fixture helpers imported by verification/demo scripts, not accumulated test output. Application sources, dependencies, datasets, production runtime and the nested duplicate were preserved.
- Post-compaction isolated FastAPI startup smoke check passed: real model loaded, 75 ordered features, model insights/mapping available without loose schema sources, local HTML/JavaScript/Chart.js delivery, empty isolated history and no active capture. Temporary verification runtime was removed and service threads stopped. **296 tests collected successfully in 4.29s**; collection is not a new full-suite execution or efficacy result. The earlier 78-pass/1-skip cleanup regression above remains the executed targeted suite.
- **104 application/model/test/launcher files matched their pre-compaction SHA-256**. Both model artifacts remain unchanged: wifi_ids_lgbm.pkl `96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9`; model_features.pkl `44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88`. ZIP SHA-256: `b7e52547827d1f4ed6493a3d33a442a4a6f23ebc1926e8069de677098fe3a9f5`.
- README, PROJECT_PLAN and FINAL_AUDIT now explain the archive location. This maintenance step verifies retained software/evidence integrity, not physical Live capture, independent detection quality or a new CPU/RAM benchmark.

## Newly attached USB Wi-Fi: read-only preflight — 2026-12-07 (Asia/Saigon)

- User reported plugging in a USB adapter and asked how to test. Read-only Windows PnP/PnPUtil inspection found **UB91**, hardware ID **USB\VID_0CF3&PID_9271**, matching the AR9271 chipset family. Retail brand/model is not established by that shared ID. Windows 11 Home x64 build26300 reports **Code28 / CM_PROB_FAILED_INSTALL**, problem status **0xC0000490 / STATUS_PNP_NO_COMPAT_DRIVERS**. No compatible driver is currently selected; USB does not appear among network/capture interfaces.
- Get-NetAdapter still lists Intel AX201 (Wi-Fi2) and Realtek Ethernet only; Dumpcap enumerates8 interfaces without the USB. Existing Intel WlanHelper modes remains managed; current link types EN10MB/DOCSIS. USB monitor capability is **unknown until a functioning driver exists**, not proven unsupported. No Live capture, adapter/mode/channel/Registry change or driver installation was performed.
- Initial sandbox CIM queries were access-denied; user-context read-only queries supplied the above evidence, without changing ACLs. Microsoft documents Code28/status0xC0000490 at https://learn.microsoft.com/en-us/windows-hardware/drivers/install/cm-prob-failed-install . Official Catalog has AR9271 entries matching this hardware ID, but these legacy entries do not establish Windows11 or Npcap monitor compatibility: https://www.catalog.update.microsoft.com/ScopedViewInline.aspx?updateid=e9d11a23-5b0d-4796-ae67-22410f305717 . No driver package downloaded or installed; driver changes require separate user authorization. No new work/report folder was created. Physical Live and independent efficacy remain unverified.

## User-authorized AR9271 driver installation — 2026-12-07 (Asia/Saigon)

- User explicitly replied **“xử lí đi”** to permission to handle the USB driver. Scope: the attached USB\VID_0CF3&PID_9271 only. Direct Catalog/ALFA HTTPS attempts timed out; Windows Update search succeeded and offered an exact matching driver: update **13c0bc29-429c-4dee-97c9-c9935015e1c6**, revision2, Atheros AR9271 Wireless Network Adapter, maximum download **1,692,788 bytes**. Driver is legacy; no inferred Windows11/monitor success from its age or Catalog listing.
- A one-shot elevated hidden PowerShell helper selected exactly that cached Windows Update ID, validated its hardware ID/model and a single attached target, downloaded via Windows Update, then installed only the one selected driver. Both per-update download/install **ResultCode2 / HRESULT0**; IsDownloaded=true; **RebootRequired=false**, no reboot performed. Windows Update handled package validation; no unsigned installer, force-install, signature bypass, security/Registry/Npcap/Intel-driver changes or broad Windows update installation. The web application was not elevated.
- Actual post-install Windows evidence: **PnP OK / Class Net / ProblemCode0**, provider Atheros Communications Inc., driver **2.0.0.32**, published INF **oem79.inf**; Win32_PnPSignedDriver **IsSigned=true**, signer **Microsoft Windows Hardware Compatibility Publisher**. USB interface **Wi-Fi**, GUID555BCE4B-713B-4E2E-9132-DB5D5D6114D7, disconnected/managed. Intel AX201 **Wi-Fi2 remains Up**. Do not stop arbitrary processes based on the initial launcher PID; the elevated setup returned its own completed status.
- Real application GET /api/interfaces?refresh=true recognizes the new USB (8 total current interfaces, not a claimed9; a prior virtual entry retired). GET /api/interfaces/110a0bc811c8f1da08b38e44/capabilities?refresh=true returns **monitor_mode=supported**, WlanHelper modes **master, managed, monitor**, current managed/channel1, blockers=[], status requires_start_and_frame_verification. Current-mode link types remain EN10MB/DOCSIS, raw_link_type_reported=false: these managed-mode results do not establish or disprove raw monitor capture. Npcap1.90/raw enabled/service running remain unchanged.
- GET /api/health HTTP200/model_loaded=true; /api/capture/status idle/active=false/capture_verified=false. **No physical capture, Start, adapter mode/channel change, network connection or fake prediction/alert**. Read-only WlanHelper channel queries find Intel161 versus USB1: physical testing needs the correct authorized network/channel. Legacy netsh prints band placeholders with0MHz; do not treat those as proof of usable5GHz. No hardware-reported mode support is presented as observed802.11 success.
- Both supplied model SHA-256 still match protected baseline96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9 and44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88. No training, dependency install or application-source changes. Updated existing README/plan/Live guide/limitations; transient setup status under work/server-temp is removed after verification, no new permanent work folder or cleanup script. This is executed driver/API diagnostics, not a new pytest suite, performance benchmark or independent efficacy evaluation.

## First user-started Live failure and USB recovery — 2026-12-07 (Asia/Saigon)

- User explicitly selected the USB/network, acknowledged passive monitoring and mode restoration, pressed Start, then supplied the failure screenshot. Read existing session c7396e1ffae04b05b739020a81a5b026: **0 frames/0 samples**, capture_verified=false, no predictions/alerts. Dumpcap activated, later exit1, no useful failure text beyond its start/deprecation notice. Terminal adapter_restore_required replaced the earlier exception; the original capture cause cannot be recovered from this old session and is not invented.
- Actual USB mode was monitor; application restoration evidence contains **WlanHelper error5 / Access is denied**. A separately elevated, bounded helper for exactly GUID555BCE4B-713B-4E2E-9132-DB5D5D6114D7 returned setter Success/exit0 but read-back remained monitor. This was recorded as failure, not successful recovery. With capture inactive, a second helper ran PnPUtil /restart-device only for the attached USB\VID_0CF3&PID_9271 target. Exit0/device restarted, repeated read-back **managed**. Intel Wi-Fi2 remained Up; no whole-machine reboot, Registry/security/driver change or new capture was performed. Recovery was for the previously user-started session, not an automatic unapproved Start.
- Read-only association comparison confirms the selected BSSID belongs to current Intel connection; WlanHelper reports **Intel channel161 versus USB channel1**. Session options contained2412MHz; this is a comparison field, not a channel setter. Channel mismatch is observed, but the exact cause of0 frames is not independently established. User needs the correct authorized target/network/channel before another physical test. USB reported a bad OID/channel response while stuck in monitor; numeric junk from that response was not treated as a valid channel.
- Scoped software fix: Streaming._live now saves a bounded capture_error in status and persisted summary before finally/restore can replace the terminal error. Live UI displays that original failure alongside a distinct restoration failure; it does not manufacture an original error when capture itself succeeded. Existing terminal failure/cleanup latch and privilege boundaries remain; restarting the backend is required to load the patch and clear the previous latch after verified hardware recovery. No whole-application elevation or automatic new capture.
- Regression on Phase5/FinalAudit/Frontend: first run **52 passed,2 failed in131.73s**. Both new failures were in the test double's restoration-call assertion (the overridden function did not increment the old counter); capture-error preservation and database assertions already passed. Corrected the fixture instrumentation; focused rerun **3 passed,28 deselected in33.97s**, including both dual-failure cases and restoration-only failure. **54 distinct targeted cases resolved**, not a second all-green full-suite run. Controlled bytes/mock driver tests do not demonstrate working physical capture. No new independent-data evaluation or latency/RAM benchmark.
- Only streaming.py, live.js and the existing Phase5 test source changed, plus existing handoff docs. Trusted model artifacts remain unchanged. Fresh test/helper scratch under work/server-temp is removed after recording results, with resolved bounds and no recursive deletion/following reparse targets. Production failed-session evidence/history is preserved.

## GitHub source-sharing preparation — 2026-12-07 (Asia/Saigon)

- User requested .gitignore and README updates for their own push to luaniikvi/AnToanMangKhongDay, with no per-machine failure sentence in the public README. Reworked the application overview, current feature scope, local startup, compatible input, AI limitations and documentation links. Live remains explicitly experimental; no unsupported success or independent-efficacy claim. The original CLI/training reference section was preserved, with the inference-only startup warning above it.
- Added ignore rules for environment secrets/private keys, packet captures, SQLite files/sidecars, operational logs/caches and the root nested duplicate. Anchored local dataset/work/runtime paths at the project root: the previous unanchored data/ rule also excluded backend/app/core/data/awid2_schema.json. The required mapping schema, supplied model artifacts, source, tests and local vendor license remain eligible for sharing. .env.example is allowed if added later; no example file or new dependency was created.
- Executed ignore verification with ripgrep's Git-ignore matching outside a repository: **18 excluded-file cases,2 allowed-file cases,16 required publish paths and5 excluded directory groups passed**. README relative links/fences and omission of personal hardware failure details passed; temporary probe files were individually removed. Both protected model SHA-256 remain unchanged. Documentation/ignore-only change; no new application pytest run or Live test claimed.
- This extracted root still has no .git. No Git initialization, staging, commit, push or remote modification was performed. The supplied GitHub URL could not be opened by the web reader; all edits and verification used the local project. Historical local work evidence remains ignored, with no broken archive-download link in README. Existing tracked files in another checkout still require index review because ignore rules do not untrack them.

## User-authorized GitHub push preparation — 2026-12-07 (Asia/Saigon)

- User explicitly requested pushing the current version to luaniikvi/AnToanMangKhongDay. Git HTTPS access succeeded in the authorized user context using the existing credential manager; no credential/token was printed or embedded in a URL. Remote HEAD is main at3d68cff7f5d03e86c21ff444fb10d1b87f6c5e39. Initialized Git in the project root and fetched that history; a mixed reset established the existing main commit as the parent without modifying working files. No force-push or unrelated-history replacement.
- Pre-stage source inventory:125 eligible files /14,988,268 bytes, excluding local environment/runtime/work/dataset/captures/secrets and the nested duplicate. Limited private-key/API-token pattern scan found no matches among eligible text files; this is not a comprehensive secret audit. Both model artifact hashes remain at the protected baseline and their Git blob IDs match the existing remote model blobs.
- .gitignore/README verification from the preceding entry remains applicable; no application/model changes or new Live capture were made for publication. AGENTS and the plan now distinguish the original extracted download from the user-authorized Git checkout. Commit/push outcome is verified against the remote and reported in the user handoff, rather than pre-claimed here.

## Linux setup documentation on the published feature branch — 2026-12-07 (Asia/Saigon)

- The prior source commit0ff733a was successfully pushed to feature/wifi-sentinel-dashboard; remote main remained3d68cff. User then asked to upload the Linux guidance. Added a README quickstart and docs/INSTALL_LINUX.md on the same feature branch, preserving the instruction not to push/merge main.
- Documented branch-specific clone, a separate Python3.13 venv, requirements/pip check, local temp/cache paths, scripts/serve.py, TShark/Dumpcap discovery and Npcap being Windows-only. Described Linux manual BSSID input, unverified capture capability/restoration and optional PDF font dependency. No adapter state/driver changes, dependency installation, training or new capture performed for this task.
- Linux execution has **not been tested** in this Windows workspace. Documentation states this explicitly; static command/path/link checks and the existing launcher help are not claimed as Linux or physical-Live acceptance. Model artifacts remain unchanged. Commit/push result is verified against the feature branch in the user handoff.
- Validation passed: relative documentation links,4 Bash-block syntax checks using the existing Git Bash parser, scripts/serve.py --help on Windows, preserved legacy CLI reference, both protected model SHA-256 and Git whitespace checks. No new dependency or test-output folder was created.


## Local Windows startup on C: ? 2026-12-07 (Asia/Saigon)

- User requested environment installation and execution of `start.bat`, then explicitly selected C: because D: is unavailable. Created root `.venv` with existing Python 3.13.7; installation temp/pip cache stay under root `work/`, application data under root `runtime/`. Installed `requirements.txt`, then lightweight pytest/httpx2/psutil to verify demonstrated defects. Base Python was not moved or modified. Final `pip check` passed; resolved versions recorded in `work/startup-installed.txt` (not an assertion that the old lockfile exactly matches this install).
- Installation completed successfully. An early launcher attempt while pip was still finishing failed with missing FastAPI; it was retried only after pip exited successfully and FastAPI/LightGBM/scikit-learn imports passed. Actual `start.bat --port 8000` opens the browser and serves loopback with a single worker. Server remains running for the user, PID7352 at the time of verification. Original server was gracefully stopped using console Ctrl+C before restarting to load the scoped fix; log confirms application shutdown complete. No capture was active.
- Demonstrated `/api/interfaces` HTTP500: optional D:/Wireshark probes raised WinError1005 before reaching the installed C:/Program Files/Wireshark tools. Scoped discovery loops in `core/tshark.py` and `services/capture_diagnostics.py` now skip inaccessible candidate paths. Two controlled regression cases reproduce an unreadable optional volume and verify fallback for TShark and Dumpcap; these are software contracts, not hardware success evidence.
- Found Windows Git CRLF conversion changed the vendored Chart.js SHA256. Normalizing only line endings reproduced the exact existing provenance size/hash for both Chart.js and its license, so restored those bytes without downloading/replacing a library. Added `.gitattributes` to preserve LF for vendor files. Actual HTTP-served Chart.js now matches `3f288f4f26882c26b58931fb586a9b4f30370b5de38d69dc005b0bd05b08e113`.
- First targeted run: **64 passed,1 skipped,5 failed /21.11s**, retained in `work/startup-tests.xml`: one vendor hash failure corrected above; four capture-path tests hit the machine's unsupported TShark version before their intended quota/spawn/USB assertions. Applicable rerun excluding those four environment-blocked cases: **65 passed,1 skipped,4 deselected /20.82s**, `work/startup-tests-final.xml`. The skip needs real supplied data. These results are not a full-suite pass; no physical capture or independent efficacy evaluation was performed. Existing controlled unit fixtures stay isolated in `work/startup-tests*`, never product telemetry.
- Actual HTTP/WebSocket startup probe: **25 checks passed**, `work/startup-smoke.json`: healthy model,75 features/four classes,load_count1/two threads, eight navigation routes and local assets, dashboard/history/alerts/settings/report capability/stream status, read-only interface listing, rejected foreign Origin and model-file access, two WebSocket hello/ping/pong connections. Physical Live remains inactive. Ten sequential health requests median15.09ms/max27.33ms; this is loopback request latency, not detection latency or load testing. Browser was opened by the launcher; no manual end-to-end browser walkthrough claimed.
- Current machine evidence supersedes older-machine assumptions for this install: **11 capture interfaces**, TShark/Dumpcap found on C:, installed TShark **4.6.0**, Npcap service running/DLL present/**Dot11Support=false**. Actual read-only mapping probe returns **unsupported_tshark** because verified mapping requires5.0.x (`work/startup-capture-limitation.json`). PCAP/Replay/Live acceptance remains blocked by current tool/capture configuration. No Wireshark upgrade, Registry/driver/adapter changes or network capture was performed.
- Resource snapshot `work/startup-resources.json`: actual idle server RSS **189767680 bytes /180.98MiB**; one-second CPU sample0 CPU-s (not a long idle or peak claim). Project logical file size **485684453 bytes /463.18MiB**, including `.venv`377268510 bytes and work93243662 bytes; excludes Git/dataset directories. Observed snapshot is under1GiB RSS/3GiB storage; no stress or many-hour verification. Later evidence/doc writes can add small amounts.
- Both protected model hashes match before/after and original baseline: `wifi_ids_lgbm.pkl` = `96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9`; `model_features.pkl` = `44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88`. Evidence in `work/startup-model-hashes-before.json`, `work/startup-model-hashes-after.json` and startup smoke JSON. No training, dataset download, user-file deletion or Git publication. Updated Windows installation notes to distinguish this C: installation from historical D: evidence.

## UI/UX implementation — 2026-12-08 (Asia/Saigon)

- Implemented user-authorized production frontend redesign on the existing eight-route FastAPI/vanilla-JS application. Added Porcelain/Teal and Obsidian/Aurora tokens, locally licensed Noto Serif, Vietnamese navigation, collapsible SVG sidebar, pre-paint local theme preference, themed charts, responsive tables and real-job pipeline visualization. No API contract/schema, model, feature extraction or capture algorithm changes. Scoped CSP fix removes a Chromium-invalid IPv6 WebSocket token while preserving same-origin/loopback restrictions.
- Dashboard now retains metric/canvas DOM and patches changed sections; Live/Replay reuse Chart instances instead of recreating on each sample. Chart theme listeners are cleaned on route/page exit. No animation library or extra animation timer. Missing independent metrics remain explicit; no unsupported AP/device inventory, topology or random radar nodes were added.
- Actual Edge browser verification: 32 route/viewport combinations (1440/1024/768/390), plus all eight Light desktop routes; no page/console errors or page overflow. Theme persistence, collapse, drawer Escape/inert, reduced motion, file/date validation, REST error/recovery and controlled denied-state display verified. Isolated port8011 contract input (75 all-missing values, not real traffic) exercised actual upload/inference, insufficient-data detail/review restriction and CSV report/download; it never entered production runtime. A 300-update chart contract verifies instance reuse/theme/cleanup and stable dashboard nodes.
- Python initial run: 68 passed,4 failed. Three existing PCAP/Replay cases require mapping-compatible TShark (installed4.6.0 vs verified5.0.x); one existing cmd launcher harness fails quoting this path's spaces/ampersand. Applicable run:68 passed,4 deselected /19.96s; final frontend-only rerun14 passed /2.13s. These overlapping runs are not additive; no full-suite pass claimed. No tool/driver installation or launcher change to mask those limits.
- Token text contrasts on background/panel/sidebar: minimum6.27:1 Dark and4.72:1 Light. Short24.28s dashboard/health snapshot: server RSS188071936→188444672 bytes (~179.7MiB),0.1562 CPU-s; health median14.48ms/max20.92ms. Project logical size668969534 bytes (~638MiB) excluding Git/dataset/nested duplicate; browser/base Python/external capture tools excluded. Not capture/inference peak or long-duration acceptance. Playwright/greenlet are verification-only installs in the existing C: venv; Edge reused, no browser download. Prior user-authorized C: environment retained because D: is unavailable.
- Both streams remained idle; read-only inventory returned11 interfaces. No capture, network/adapter/Registry change, training, independent traffic efficacy, synthetic product alert, publication or user-file deletion. Both protected artifact hashes match the before-phase baseline: model96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9; features44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88. Preserved all pre-existing working-tree edits.
- Source map, implementation decisions, evidence and explicit limits: docs/UI_UX_REDESIGN.md. Local screenshots/JSON/XML: work/ui-redesign/. Main app served at127.0.0.1:8000; isolated verification server stopped after tests.

## Repository cleanup — 2026-12-08

- User requested removing unnecessary files from the repository while keeping clone/install/run supported. Removed docs/PHASE1_INFERENCE.md through docs/PHASE6_THREATS.md, docs/UI_UX_REDESIGN.md and scripts/run_server.ps1 (eight files, 80,225 bytes). Local recovery copies remain under ignored work/repo-prune-backup-20261208/; they are not needed by the application or included in a clone.
- Keep start.bat and scripts/serve.py, original CLI modules and file_manager.py, backend/static/vendor/fonts/licenses/provenance/schema, all five model/metadata/visual assets, tests and resource probes. No source/behavior/model/data changes. Original phase references and PowerShell commands earlier in this log are historical; current instructions are README, docs/INSTALL_WINDOWS.md, docs/INSTALL_LINUX.md, docs/USER_GUIDE.md and docs/LIVE_MONITORING_GUIDE.md. PROJECT_PLAN and active document links were updated. Removed the duplicated legacy training tutorial from README; legacy CLI implementation remains intact.
- Executed existing .venv Python with bytecode disabled, temp and pytest basetemp under ignored work/repo-prune-tests/. D: is absent; reused the previously user-authorized C: environment without installing/moving anything. Command: .venv/Scripts/python.exe -B -m pytest tests/test_phase1_inference.py tests/test_phase4_frontend.py -q -p no:cacheprovider --basetemp work/repo-prune-tests/pytest-temp. Result: 58 passed, 1 skipped in 15.60s. This covers inference/legacy parity contracts and HTTP/static/local-asset delivery; the independent-input test is skipped because suitable input is absent. No claim of real Live or security efficacy.
- start.bat --help and scripts/serve.py --help both exit 0. All local Markdown file-link targets in remaining tracked documents exist. Replaced the pre-existing broken work/evidence.zip link with an explicit historical/local-only note; that archive is absent and is not distributed. No fresh clone installation/dependency download was performed.
- Protected SHA-256 before/after: wifi_ids_lgbm.pkl = 96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9; model_features.pkl = 44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88. Both unchanged. Remaining source manifest has 129 existing tracked files, approximately 16 MiB; this excludes .git history, .venv, dataset and ignored runtime/work. Cleanup does not rewrite history or reclaim old Git objects. CPU/RSS/latency were not remeasured for this documentation/wrapper removal; prior performance figures remain historical.
- No commit/push, history rewriting, physical capture, driver/network/Registry modification, dataset download or training was performed.
- Publication follow-up (2026-12-08): user explicitly authorized pushing this cleanup. Fetched origin; current branch feature/wifi-Uiiiiiiii and remote both pointed to ad53017 before the cleanup commit. Publish only the reviewed cleanup on this branch with a normal push; preserve history and exclude ignored backups/runtime.
