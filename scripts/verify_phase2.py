"""Measure Phase 2 imports/inference/TShark children; never train or capture.

--contract explicitly builds small deterministic FILE fixtures for I/O/memory
verification. These are not independent traffic or security efficacy evidence.
"""

import argparse
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
import threading
import time

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from verify_phase1 import directory_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--contract", action="store_true", help="Explicitly use constructed contract files; no efficacy claims")
    parser.add_argument("--csv", type=Path)
    parser.add_argument("--pcap", type=Path)
    parser.add_argument("--tshark", type=Path)
    parser.add_argument("--output", type=Path, default=ROOT / "work" / "phase2_resources.json")
    args = parser.parse_args()
    process = psutil.Process()
    stopped = threading.Event()
    observed = {"parent_peak": process.memory_info().rss, "combined_peak": 0, "children": {}}

    def sample():
        while not stopped.is_set():
            total = rss = process.memory_info().rss
            observed["parent_peak"] = max(observed["parent_peak"], rss)
            for child in process.children(recursive=True):
                try:
                    info, cpu = child.memory_info(), child.cpu_times()
                    total += info.rss
                    record = observed["children"].setdefault(child.pid, {"pid": child.pid, "name": child.name(), "peak_rss": 0, "sampled_cpu_seconds": 0})
                    record["peak_rss"] = max(record["peak_rss"], info.rss)
                    record["sampled_cpu_seconds"] = max(record["sampled_cpu_seconds"], cpu.user + cpu.system)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            observed["combined_peak"] = max(observed["combined_peak"], total)
            stopped.wait(.02)

    cpu_before = process.cpu_times()
    started = time.perf_counter()
    watcher = threading.Thread(target=sample, name="phase2-resource-probe", daemon=True)
    watcher.start()
    try:
        from backend.app.core.analysis_export import export_csv
        from backend.app.core.file_analysis import FileAnalyzer
        from backend.app.core.inference import artifact_checksums, get_inference_engine
        before = artifact_checksums()
        engine = get_inference_engine().load()
        load_rss = process.memory_info().rss
        root = ROOT / "work" / "phase2-probes"
        root.mkdir(parents=True, exist_ok=True)
        workspace = Path(tempfile.mkdtemp(prefix="contract-" if args.contract else "input-", dir=root))
        inputs = []
        if args.csv:
            inputs.append(args.csv)
        if args.pcap:
            inputs.append(args.pcap)
        if args.contract:
            sys.path.insert(0, str(ROOT / "tests"))
            from capture_fixtures import pcap_bytes, pcapng_bytes, wifi_frames
            csv_path = workspace / "CONTRACT-not-real-traffic.csv"
            with csv_path.open("w", encoding="utf8", newline="") as output:
                writer = csv.writer(output, lineterminator="\n")
                for _ in range(5000):
                    writer.writerow([str(index % 2) for index in range(154)])
            frames = wifi_frames() * 500
            pcap_path = workspace / "CONTRACT-not-real-traffic.pcap"
            pcap_path.write_bytes(pcap_bytes(frames))
            ng_path = workspace / "CONTRACT-not-real-traffic.pcapng"
            ng_path.write_bytes(pcapng_bytes(frames))
            inputs.extend([csv_path, pcap_path, ng_path])
        analyzer = FileAnalyzer(engine, tshark_path=args.tshark)
        analyses = []
        for number, path in enumerate(inputs):
            result = export_csv(analyzer.run(path), workspace / f"result-{number}.csv")
            analyses.append(result)
        after = artifact_checksums()
        rss_after = process.memory_info().rss
    finally:
        stopped.set()
        watcher.join(timeout=2)
    wall = time.perf_counter() - started
    cpu = process.cpu_times()
    parent_cpu = cpu.user + cpu.system - cpu_before.user - cpu_before.system
    folders = {name: directory_bytes(ROOT / name) for name in [".venv", "work", "runtime", "saved_models", "backend", "tests", "docs", "scripts"]}
    project = directory_bytes(ROOT, exclude={".git", "data"})
    tshark_install = directory_bytes(analyzer.tool.path.parent) if any(path.suffix.lower() != ".csv" for path in inputs) else None
    children = list(observed["children"].values())
    sampled_child_cpu = sum(child["sampled_cpu_seconds"] for child in children)
    report = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "scope": "Fresh process: actual model + streamed CSV/PCAP/PCAPNG and real TShark children. No browser, API, driver installation or live capture.",
        "input_scope": "CONSTRUCTED CONTRACT FILES, not independent traffic or an efficacy benchmark" if args.contract else "User input; independence and labels not automatically established",
        "analyses": analyses, "cpu_threads": engine.config.cpu_threads,
        "artifact_checksums_before": before, "artifact_checksums_after": after, "artifacts_unchanged": before == after,
        "rss_after_load_bytes": load_rss, "rss_after_analysis_bytes": rss_after,
        "observed_parent_peak_rss_bytes": observed["parent_peak"],
        "observed_parent_plus_children_peak_rss_bytes": observed["combined_peak"],
        "sample_interval_ms": 20, "children": children,
        "wall_seconds": wall, "parent_cpu_seconds": parent_cpu,
        "observed_child_cpu_seconds": sampled_child_cpu,
        "child_cpu_caveat": "Sampled maxima per PID can miss CPU before exit; not exact wait/rusage accounting.",
        "parent_cpu_percent_one_core": 100 * parent_cpu / wall,
        "observed_combined_cpu_percent_whole_machine": 100 * (parent_cpu + sampled_child_cpu) / wall / (psutil.cpu_count() or 1),
        "project_bytes_excluding_training_data": project, "folder_bytes": folders,
        "tshark_install_bytes_separate": tshark_install,
        "remaining_child_processes": [child.pid for child in process.children(recursive=True)],
        "under_1gib_observed_combined_rss": observed["combined_peak"] < 1024 ** 3,
        "under_3gib_project_plus_tshark": project + (tshark_install or 0) < 3 * 1024 ** 3,
        "independent_evaluation": "PENDING: no independent labeled inputs/paired AWID-PCAP supplied",
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf8")
    print(json.dumps({key: value for key, value in report.items() if key != "analyses"}, indent=2, ensure_ascii=False, allow_nan=False))
    if not report["artifacts_unchanged"] or not report["under_1gib_observed_combined_rss"] or not report["under_3gib_project_plus_tshark"] or report["remaining_child_processes"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
