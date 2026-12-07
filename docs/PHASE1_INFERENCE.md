# Phase 1 — read-only inference contract

This phase implements the shared inference core, not API, UI, packet capture, PCAP extraction, alerts or replay scheduling. Passing an input's `mode` through the core does not establish that a capture occurred. Phase 2 subsequently adds the [offline file analyzer](PHASE2_ANALYZER.md) and publisher-schema mapping. `model_info()` still explicitly marks independent PCAP/AWID parity and Live capture as unverified; schema/type and constructed-file contract evidence are separate.

## Reused code and protected artifacts

`file_manager.load_model_for_inference()` loads the supplied project model and saved feature list. `file_manager.preprocess_for_inference()` remains the raw AWID conversion path, including numeric/hex conversion, float32 and NaN. Model/report training functions are never called. Only plotting and download-only imports were moved inside their existing functions.

The engine checks the model's actual feature names, feature count and `classes_`, and maps probability columns through those class IDs. A lock protects first load, another serializes predictions, and the process-level factory returns one shared engine. CPU limiting changes only the in-memory model parameter; artifact files are never rewritten.

## Calling the engine

```python
import pandas as pd
from backend.app.core.inference import get_inference_engine

engine = get_inference_engine().load()
raw = pd.read_csv("a_user_supplied_awid_sample.csv", header=None, na_values="?", nrows=4096)
result = engine.predict_raw(raw, mode="offline")
records = result.to_dict()
```

The example requires a real user-supplied AWID-format sample. It is not an included dataset or an automatic download.

- `predict_raw(frame)`: 154 positional AWID columns, or 155 including a label. The label is ignored by inference; ground-truth validation/evaluation belongs to the CSV analysis phase.
- `predict_one(values)`: one raw positional AWID sample, same result envelope with one record.
- `predict_features(frame)`: exactly the 75 saved `feat_N` columns. Input order may differ; output to the model follows the saved artifact. This adapter does not verify the semantics of an external PCAP extractor.
- `iter_raw_chunks(frames)`: yields a bounded response per input chunk, for later file jobs.
- `model_info()`: actual artifact hashes, index schema, classes, runtime configuration and historical metadata. Historical accuracy is not current-session accuracy.

Invalid structure, malformed numeric values, infinities, overflow, invalid model probabilities or inconsistent artifacts raise explicit errors. Missing values are not replaced with zero. Unlike the legacy whole-column fallback, malformed nonmissing values are rejected before invoking legacy conversion; valid input remains compatible.

## Result semantics

Each record carries position within its request, predicted class/label, prediction score, per-class probabilities, status, number/fraction of observed features and UTC inference timestamp. This timestamp is not the original packet timestamp; packet provenance is added by later input adapters.

- `predicted`: usable values and top score at or above the configured threshold.
- `low_confidence`: a class was predicted but its top score is below the configured threshold. This is not an automatically calibrated risk level.
- `insufficient_data`: fewer observed features than the configured minimum; no invented class, score or probabilities are returned.

The default minimum is one observed feature: only entirely unobserved rows are gated by default. A stronger field/coverage policy requires real validation evidence; it cannot be inferred safely from missingness alone because many AWID fields legitimately do not apply to every frame. Coverage is always exposed for later quality policies.

The confidence threshold starts at 0.60 as a configurable operational heuristic, not a validated detection or risk threshold. The API/alert phase must expose and document policy changes. Per-class `predict_proba` outputs have not been calibrated for probability of compromise.

The response reports `inference_time_ms` (sum of actual estimator call times) and `processing_time_ms` (validation/preprocessing/inference/result assembly, after model loading). Neither is capture-to-alert latency. Batches default to 512 rows, at most 4096; responses are limited to 50,000 rows. Large files must be chunked by their later analyzer.

The `mode` argument is provenance supplied by a trusted future input adapter. It is not proof of physical capture and must not be accepted as an arbitrary user claim by a future upload API. CSV/file uploads are Offline; recorded timing playback is Replay; only the actual capture controller may mark Live.

## Windows verification

Use the existing D: environment. Keep temporary files on D: in the current terminal:

```powershell
$env:TEMP = "$PWD\work\pip-tmp"
$env:TMP = $env:TEMP
$env:PYTHONDONTWRITEBYTECODE = '1'
.\.venv\Scripts\python.exe -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase1-pytest
.\.venv\Scripts\python.exe scripts/verify_phase1.py
```

To exercise an actual AWID CSV already owned by the user:

```powershell
$env:WIFI_SENTINEL_TEST_CSV = 'D:\path\to\a_real_awid_sample.csv'
.\.venv\Scripts\python.exe -m pytest -q tests -W error -p no:cacheprovider --basetemp work/phase1-pytest
.\.venv\Scripts\python.exe scripts/verify_phase1.py --csv $env:WIFI_SENTINEL_TEST_CSV
```

Tests use clearly labeled constructed inputs and mock estimators for validation, label-order, caching and CLI-parity contracts. They are never fed into the production dashboard as real data and do not establish attack-detection accuracy. The real-CSV test is skipped explicitly if no sample is provided. A provided file still needs an independent source/ground-truth manifest before any independent-efficacy claim is made.

The resource script loads the actual model in a separate process and records CPU time, RSS/observed peak, package versions, disk footprint and before/after hashes in `work/phase1_resources.json`. Without `--csv`, it measures startup/model loading only; it does not claim sustained inference or real-time performance.

Verified on 2026-12-04: 44 tests passed, one actual-CSV test explicitly skipped; `pip check` passed. Exact Windows/Python 3.13 dependency versions are recorded in `requirements-lock.txt`. See PROGRESS.md for measured startup resources, hash evidence and remaining gates.
