# WiFi Sentinel AI — development rules

## Scope and authority

- Work in this project root, not the nested duplicate `AnToanMangKhongDay-main/`.
- Windows-first, local-first, modular and lightweight. Linux capture compatibility is supplementary.
- Implement one approved phase at a time. Describe changes before executing a new phase; finish tests and update PROGRESS.md before stopping.
- The user's current task explicitly authorizes Phase 7 (Testing, Optimization & Finalization), including full software/API/UI checks, error/security/resource/latency verification, scoped fixes, start.bat, install/use/demo docs and final status. Reuse Phases 1–6; preserve all model/data/provenance rules. User confirms independent traffic is absent; use an existing AWID Test only if actually available and label dataset testing separately from independent evaluation. Do not download datasets, train, change drivers or install heavy software. Physical capture is not authorized automatically; perform read-only capability diagnostics and record unavailable hardware evidence honestly. Deliver the explicitly requested launcher/demo/documentation within Phase 7 even though older roadmap entries placed them in Phase 8. Do not infer permission for external publication or a new release phase.
- The project initially came from an extracted download without `.git`. On 2026-12-07 the user explicitly requested pushing the current source to `luaniikvi/AnToanMangKhongDay`; Git was initialized and the existing remote history fetched for that authorized task. Preserve that history. Further Git publication or user-file deletion requires applicable user instructions; never infer authorization for force-push or history rewriting.
- The current Final Audit & Acceptance Testing request extends Phase 7 verification: re-check current hardware (user has enabled raw 802.11), repair demonstrated defects, preserve artifact/data rules, prepare adapter-selection/hotplug software tests and the specified final audit/demo/live/limitations handoff documents. PASS needs executed evidence; separate hardware/data blockers and unsupported/unimplemented items. No driver/Registry/network changes or physical capture without explicit Start/network authorization.

## Required architecture

- User-authorized SOC redesign (2026-12-12) supersedes the Tkinter default below: use PySide6 Essentials/QSS for the default native desktop and all eight workspaces. Preserve Tkinter compatibility, local backend/API/model/data/capture gates and loopback lifecycle. Keep downloads, pip cache, temporary files, GUI preferences and evidence on D:. No datasets/training/drivers/heavy infrastructure, physical capture or Git/GitHub actions in this redesign. This is an authorized Phase 7 usability implementation, not a publication phase.
- User-authorized desktop conversion (2026-12-08): make a native Tkinter desktop tool the default launcher, retaining the existing local inference/FastAPI/SQLite/capture services and all provenance rules. The current request supersedes the HTML-only UI requirement for the default product; legacy web assets/CLI may remain for compatibility. No browser is opened by the desktop launcher. Do not access, fetch, commit, push or otherwise change GitHub for this task.
- Python, FastAPI, Uvicorn, Pydantic, standard-library sqlite3, WebSocket.
- HTML5, CSS3, vanilla JavaScript and locally served Chart.js; one backend serves API and static assets.
- TShark, Dumpcap and Npcap for Windows capture. No required VMware or Kali Linux.
- Do not introduce React, TypeScript, Node.js, Vite, Tailwind build tooling, Docker, Redis, Kafka, SQLAlchemy or other unnecessary infrastructure.
- Required product modules: AI inference, CSV analysis, PCAP/PCAPNG analysis, verified AWID extraction, genuine live monitoring, replay, SOC dashboard, threat detection, alerts, history, model insights, reports and settings.

## Model and data integrity

- Never train, resume training, replace or rewrite the supplied LightGBM artifacts. Never run `main.py` without `--predict` or another explicitly approved non-training operation.
- Do not call `evaluate_and_save()` for inference verification; it rewrites saved artifacts.
- Load the trusted project model once per process, validate classes and feature order against its artifacts, and limit inference threads.
- Reuse `load_model_for_inference()`, `preprocess_for_inference()` and the original numeric/hex conversion. Small, scoped lazy-import changes are allowed to keep inference lightweight.
- Record SHA-256 before and after each phase for both pickle artifacts.
- Do not invent features, fill unavailable features with arbitrary zeros, hardcode predictions or generate fake security alerts.
- Numeric NaN for genuinely absent AWID fields is valid; an entirely unobserved sample must be reported as insufficient data, not Normal.
- Unit-test fixtures and mock estimators are only for contract tests. Explicitly label them as such. They are not independent traffic, attack evidence, application telemetry or efficacy benchmarks.
- Prediction score is an uncalibrated classifier score, not a verified probability of compromise. Low confidence and insufficient data must remain explicit.
- Read column indices from `model_features.pkl`; do not infer human-readable AWID/TShark field mappings from `feat_N` alone.
- Independent-data evaluation is required and stays pending until suitable user-provided data exists. Do not download a training dataset or report tests as passed when data is absent.

## Live capture correctness

- Live monitoring is mandatory in the product roadmap, never replaced by replay or simulated traffic.
- Offline, Replay and Live must have separate, explicit provenance and status in API, storage, dashboard and reports.
- Detect interfaces, installed capture tools and Npcap/driver state. Query supported link types and monitor-mode capability; only confirmed 802.11 frames establish a usable capture path.
- Distinguish missing tools, missing driver, permissions, unsupported capability, unknown capability, wrong link type, wrong channel and no observed traffic. Retain diagnostic evidence and do not guess a failure cause.
- Never feed Ethernet/IP-only captures to this Wi-Fi model as if they were compatible 802.11 data.
- Passive capture only on an authorized network. No attack generation, injection, jamming or disconnection features.
- Changing monitor mode can disconnect the monitoring adapter. Require an explicit user Start action before capture or changing adapter state; restore prior state where possible on Stop.
- No automatic elevation of the entire web application. Npcap installation is a system-driver operation and needs a separate user-approved step.

## Resource and operational limits

- Targets: application RSS under 1 GiB in ordinary operation; installed application, environment and runtime storage under 3 GiB excluding the existing training dataset. Measure; never claim unmeasured compliance.
- Reuse the project `.venv` on D:. Keep pip cache, temporary files, bytecode and application runtime data on D:. Do not move or reinstall the existing base Python automatically.
- No GPU or mandatory external AI/cloud service. Do not redownload data or dependencies unnecessarily.
- Single Uvicorn worker; no production reload. One shared model instance, initially two inference CPU threads.
- Bounded jobs, packet/feature queues and WebSocket subscriber queues, with both item and byte limits. Process batches/chunks and bound result retention.
- SQLite target 200 MiB including WAL/SHM; stored capture data target/hard admission cap 500 MiB. Enforce retention, account for active files and handle quota exhaustion honestly.
- Bound cache/temp/report storage; do not retain full packet payload by default. A snaplen policy must still retain bytes required by verified feature extraction.
- Throttle dashboard publication/rendering, cap chart points and packet-table rows, and paginate history.
- Bind to loopback by default, serve static files locally, restrict CORS, validate uploads and paths, and use subprocess argument lists with `shell=False`.
- Never block the API event loop with capture, large-file processing, model inference or database maintenance.

## Verification

- Preserve legacy CLI behavior and compare its inference output with the new engine on the same inputs.
- Test validation, missing values, class-order mapping, one-time loading, batching, concurrency, artifact integrity and error paths.
- Later phases must test API/uploads, actual feature mapping, alert aggregation, WebSocket reconnection, capture Start/Stop and resource cleanup.
- Report CPU, RSS, disk usage, inputs, scope and limitations per phase. Test doubles never demonstrate working live capture.
- Keep PROJECT_PLAN.md, PROGRESS.md and related docs consistent with actual implementation and measured evidence.
