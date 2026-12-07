"""Phase 2 offline analysis only. Never imports/runs the training CLI."""

import argparse
import json
from pathlib import Path
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="AWID 2 CSV or actual 802.11 PCAP/PCAPNG")
    parser.add_argument("--kind", choices=["csv", "pcap", "pcapng"])
    parser.add_argument("--csv-layout", choices=["awid", "features"], default="awid")
    parser.add_argument("--tshark", type=Path)
    parser.add_argument("--chunk-rows", type=int, default=512)
    parser.add_argument("--output", type=Path, help="New .csv path; existing files are never overwritten")
    parser.add_argument("--inspect", action="store_true", help="Inspect capture/schema/tool compatibility without predictions; CSV checks finish only during full analysis")
    args = parser.parse_args(argv)
    from backend.app.core.analysis_errors import AnalysisError
    from backend.app.core.analysis_export import REPORT_DIR, export_csv
    from backend.app.core.analysis_types import AnalysisConfig
    from backend.app.core.file_analysis import FileAnalyzer
    from backend.app.core.errors import InferenceError
    from backend.app.services.errors import ServiceError
    from backend.app.services.process_lock import ProcessLock
    cancel = threading.Event()
    run = None
    runtime_lock = None
    last_update = 0.0

    def progress(value):
        nonlocal last_update
        if time.monotonic() - last_update >= 1:
            print(json.dumps({"progress": value}, allow_nan=False), file=sys.stderr)
            last_update = time.monotonic()

    try:
        config = AnalysisConfig(chunk_rows=args.chunk_rows, csv_layout=args.csv_layout)
        run = FileAnalyzer(config=config, tshark_path=args.tshark).run(args.input, kind=args.kind, cancel=cancel)
        if args.inspect:
            result = {"mode": "offline", "source": str(run.path), "compatibility": run.inspect(), "predictions_performed": False}
        else:
            stamp = time.strftime("%Y%m%d-%H%M%S")
            output = args.output or REPORT_DIR / f"{run.path.stem}-{stamp}.csv"
            if output.resolve().is_relative_to(REPORT_DIR.resolve()):
                runtime_lock = ProcessLock(ROOT / "runtime")
                runtime_lock.acquire()
            result = export_csv(run, output, on_progress=progress)
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 0
    except KeyboardInterrupt:
        cancel.set()
        print(json.dumps({"status": "cancelled", "mode": "offline"}), file=sys.stderr)
        return 130
    except (AnalysisError, InferenceError, ServiceError, OSError, ValueError) as exc:
        error = {"status": "failed", "code": getattr(exc, "code", "analysis_failed"), "message": str(exc), "mode": "offline"}
        if run is not None:
            error["analysis"] = run.summary
        print(json.dumps(error, ensure_ascii=False, allow_nan=False), file=sys.stderr)
        return 2
    finally:
        if runtime_lock is not None:
            runtime_lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
