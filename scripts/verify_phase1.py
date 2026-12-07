"""Read-only artifact-load/resource probe; no training, capture or fake benchmarks."""

import argparse
from datetime import datetime, timezone
from importlib import metadata
import json
from pathlib import Path
import sys
import threading
import time

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def directory_bytes(path: Path, *, exclude: set[str] | None = None) -> int:
    if not path.exists():
        return 0
    total = 0
    for child in path.iterdir():
        if child.is_symlink() or child.name in (exclude or set()):
            continue
        if child.is_dir():
            total += directory_bytes(child)
        elif child.is_file():
            total += child.stat().st_size
    return total


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, help="Optional real AWID sample supplied by the user")
    parser.add_argument("--output", type=Path, default=ROOT / "work" / "phase1_resources.json")
    args = parser.parse_args()
    process = psutil.Process()
    stop = threading.Event()
    peak = [process.memory_info().rss]

    def poll_memory():
        while not stop.wait(0.02):
            peak[0] = max(peak[0], process.memory_info().rss)

    watcher = threading.Thread(target=poll_memory, daemon=True)
    cpu_before = process.cpu_times()
    wall_start = time.perf_counter()
    watcher.start()
    try:
        from backend.app.core.inference import artifact_checksums, get_inference_engine
        before = artifact_checksums()
        engine = get_inference_engine().load()
        info = engine.model_info()
        inference = None
        if args.csv:
            import pandas as pd
            frame = pd.read_csv(args.csv, header=None, na_values="?", low_memory=False, nrows=4096)
            result = engine.predict_raw(frame)
            inference = {
                "source": str(args.csv.resolve()), "rows": result.total_samples,
                "predicted_rows": result.predicted_samples,
                "inference_time_ms": result.inference_time_ms,
                "processing_time_ms": result.processing_time_ms,
                "note": "Parity/performance sample only; no independence or accuracy claim.",
            }
        after = artifact_checksums()
        rss = process.memory_info().rss
        peak[0] = max(peak[0], rss)
    finally:
        stop.set()
        watcher.join(timeout=1)
    wall_seconds = time.perf_counter() - wall_start
    cpu_after = process.cpu_times()
    cpu_seconds = (cpu_after.user - cpu_before.user) + (cpu_after.system - cpu_before.system)
    folders = {name: directory_bytes(ROOT / name) for name in [".venv", "work", "saved_models", "backend", "tests", "docs", "scripts"]}
    project_bytes = directory_bytes(ROOT, exclude={".git", "data"})
    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": "One Phase 1 process: imports and actual model loading, plus real CSV inference only if --csv is provided. Browser/API/capture not started.",
        "model": {"algorithm": info["algorithm"], "classes": info["classes"], "features": info["schema"]["count"], "cpu_threads": info["runtime_cpu_threads"]},
        "artifact_checksums_before": before,
        "artifact_checksums_after": after,
        "artifacts_unchanged": before == after,
        "rss_bytes": rss, "observed_peak_rss_bytes": peak[0],
        "memory_sampling_interval_ms": 20,
        "wall_seconds": wall_seconds, "cpu_seconds": cpu_seconds,
        "cpu_percent_one_logical_core": 100 * cpu_seconds / wall_seconds if wall_seconds else None,
        "cpu_percent_whole_machine": 100 * cpu_seconds / wall_seconds / (psutil.cpu_count() or 1) if wall_seconds else None,
        "project_bytes_excluding_training_data": project_bytes,
        "folder_bytes": folders,
        "under_1gib_observed_rss": peak[0] < 1024 ** 3,
        "under_3gib_project_storage": project_bytes < 3 * 1024 ** 3,
        "real_input_probe": inference,
        "independent_detection_evaluation": "NOT RUN: no independently labeled traffic provided",
        "pcap_mapping": "UNVERIFIED", "live_capture": "NOT IMPLEMENTED IN PHASE 1",
        "versions": {name: metadata.version(name) for name in ["numpy", "pandas", "lightgbm", "scikit-learn", "joblib", "tqdm", "psutil"]},
        "plotting_modules_loaded": any(name in sys.modules for name in ["matplotlib.pyplot", "seaborn"]),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
    if not report["artifacts_unchanged"] or not report["under_1gib_observed_rss"] or not report["under_3gib_project_storage"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
