"""Bounded CSV export; never overwrite an existing result or expose a partial success."""

import csv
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


class BoundedOutput:
    """Encode CSV records once and enforce the byte limit before writing CSV or PDF data."""

    def __init__(self, output, budget, quota_error):
        self.output = output
        self.budget = budget
        self.quota_error = quota_error
        self.written = 0

    def write(self, block):
        if isinstance(block, str):
            block = block.encode('utf-8')
        if self.written + len(block) > self.budget:
            raise self.quota_error
        result = self.output.write(block)
        self.written += len(block)
        return result


def detection_writer(output):
    writer = csv.DictWriter(output, fieldnames=FIELDS, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    return writer


def write_detection(writer, row):
    row["class_probabilities"] = json.dumps(row["class_probabilities"], separators=(",", ":"), allow_nan=False)
    writer.writerow(row)


def export_csv(run, destination: str | Path, *, on_progress=None) -> dict:
    target = Path(destination).expanduser().resolve()
    if target.suffix.lower() != ".csv":
        raise AnalysisError("export_path", "Result export must use a .csv path")
    if target == run.path or target.exists():
        raise AnalysisError("export_exists", "Choose a new output file; input/existing files are never overwritten")
    target.parent.mkdir(parents=True, exist_ok=True)
    # Standalone exports share the per-process budget check and publication lock.
    with _EXPORT_LOCK:
        budget = run.analyzer.config.max_report_bytes
        if target.is_relative_to(REPORT_DIR.resolve()):
            used = sum(path.stat().st_size for path in REPORT_DIR.rglob("*") if path.is_file())
            budget -= used
        if budget <= 0:
            raise AnalysisError("report_quota", "Report directory quota exhausted; no user files are deleted automatically")
        handle, name = tempfile.mkstemp(prefix=".sentinel-", suffix=".part", dir=target.parent)
        temporary = Path(name)
        chunks = run.iter_chunks()
        try:
            with os.fdopen(handle, "wb") as output:
                bounded = BoundedOutput(output, budget, AnalysisError(
                    "report_quota", "CSV report byte quota reached; export discarded"))
                writer = detection_writer(bounded)
                for block in chunks:
                    for row in block.rows():
                        row.update(model_checksum=block.inference.model_checksum,
                                   feature_schema_checksum=block.inference.feature_schema_checksum)
                        write_detection(writer, row)
                    if on_progress is not None:
                        on_progress(block.progress)
            if run.summary["status"] != "complete":
                raise AnalysisError("incomplete_export", "Only a successfully completed run can publish a CSV report")
            # link() atomically publishes a new file and fails if target exists;
            # unlike replace()/POSIX rename() it cannot overwrite a racing file.
            os.link(temporary, target)
            return {**run.summary, "export": {"path": str(target), "bytes": bounded.written}}
        finally:
            chunks.close()
            temporary.unlink(missing_ok=True)
