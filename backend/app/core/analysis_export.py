"""Bounded CSV export; never overwrite an existing result or expose a partial success."""

import csv
import io
import json
import os
from pathlib import Path
import tempfile
import threading

from ..config import PROJECT_ROOT
from .analysis_errors import AnalysisError


REPORT_DIR = PROJECT_ROOT / "runtime" / "reports"
_EXPORT_LOCK = threading.Lock()
FIELDS = ("mode", "source_row", "source_timestamp", "timestamp", "class_id", "predicted_label",
          "prediction_score", "status", "available_features", "feature_coverage", "expected_class_id",
          "class_probabilities", "model_checksum", "feature_schema_checksum")


def export_csv(run, destination: str | Path, *, on_progress=None) -> dict:
    target = Path(destination).expanduser().resolve()
    if target.suffix.lower() != ".csv":
        raise AnalysisError("export_path", "Result export must use a .csv path")
    if target == run.path or target.exists():
        raise AnalysisError("export_exists", "Choose a new output file; input/existing files are never overwritten")
    target.parent.mkdir(parents=True, exist_ok=True)
    # One synchronous export per process. A later job service must also provide
    # cross-process admission; this phase has no server or concurrent job pool.
    with _EXPORT_LOCK:
        budget = run.analyzer.config.max_report_bytes
        if target.is_relative_to(REPORT_DIR.resolve()):
            used = sum(path.stat().st_size for path in REPORT_DIR.rglob("*") if path.is_file())
            budget -= used
        if budget <= 0:
            raise AnalysisError("report_quota", "Report directory quota exhausted; no user files are deleted automatically")
        handle, name = tempfile.mkstemp(prefix=".sentinel-", suffix=".part", dir=target.parent)
        temporary = Path(name)
        written = 0
        chunks = run.iter_chunks()
        try:
            with os.fdopen(handle, "wb") as output:
                buffer = io.StringIO(newline="")
                writer = csv.DictWriter(buffer, fieldnames=FIELDS, extrasaction="ignore", lineterminator="\n")

                def flush_record():
                    nonlocal written
                    encoded = buffer.getvalue().encode("utf-8")
                    if written + len(encoded) > budget:
                        raise AnalysisError("report_quota", "CSV report byte quota reached; export discarded")
                    output.write(encoded)
                    written += len(encoded)
                    buffer.seek(0)
                    buffer.truncate(0)

                writer.writeheader()
                flush_record()
                for block in chunks:
                    for row in block.rows():
                        row["class_probabilities"] = json.dumps(row["class_probabilities"], separators=(",", ":"), allow_nan=False)
                        row.update(model_checksum=block.inference.model_checksum,
                                   feature_schema_checksum=block.inference.feature_schema_checksum)
                        writer.writerow(row)
                        flush_record()
                    if on_progress is not None:
                        on_progress(block.progress)
            if run.summary["status"] != "complete":
                raise AnalysisError("incomplete_export", "Only a successfully completed run can publish a CSV report")
            # link() atomically publishes a new file and fails if target exists;
            # unlike replace()/POSIX rename() it cannot overwrite a racing file.
            os.link(temporary, target)
            return {**run.summary, "export": {"path": str(target), "bytes": written}}
        finally:
            chunks.close()
            temporary.unlink(missing_ok=True)
