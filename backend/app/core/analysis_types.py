"""Bounded data and validation shared by offline analysis jobs."""

import math
import threading
from dataclasses import asdict, dataclass, field
from pathlib import Path

import pandas as pd

from ..config import MIB, csv_upload_limit
from .analysis_errors import AnalysisError
from .inference import InferenceResult


@dataclass(frozen=True, slots=True)
class AnalysisConfig:
    chunk_rows: int = 512
    chunk_bytes: int = 8 * MIB
    max_line_bytes: int = 256 * 1024
    max_csv_bytes: int = field(default_factory=csv_upload_limit)
    max_capture_bytes: int = 500 * MIB
    max_rows: int = 10_000_000
    max_report_bytes: int = 100 * MIB
    tool_idle_seconds: float = 30.0
    tool_timeout_seconds: float = 600.0
    csv_layout: str = "auto"  # Backward-compatible hint. Detection always uses the content.

    def __post_init__(self):
        for name, lower, upper in (
            ("chunk_rows", 1, 4096),
            ("chunk_bytes", 1024, 16 * MIB),
            ("max_line_bytes", 1024, MIB),
            ("max_csv_bytes", 1, 16 * 1024 * MIB),
            ("max_capture_bytes", 1, 500 * MIB),
            ("max_rows", 1, 100_000_000),
            ("max_report_bytes", 1024, 100 * MIB),
        ):
            value = getattr(self, name)
            if type(value) is not int or not lower <= value <= upper:
                raise ValueError(f"{name} must be an integer in [{lower}, {upper}]")
        for name in ("tool_idle_seconds", "tool_timeout_seconds"):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or not 0.05 <= value <= 3600
            ):
                raise ValueError(f"{name} must be finite and between 0.05 and 3600 seconds")
        if self.csv_layout not in {"auto", "awid", "features"}:
            raise ValueError("csv_layout must be auto, awid or features")


def check_cancel(cancel: threading.Event | None):
    if cancel is not None and cancel.is_set():
        raise AnalysisError("cancelled", "Offline analysis was cancelled")


def input_path(path: str | Path, kind: str, config: AnalysisConfig) -> Path:
    try:
        resolved = Path(path).expanduser().resolve(strict=True)
        if not resolved.is_file():
            raise OSError("not a regular file")
        size = resolved.stat().st_size
    except (OSError, ValueError, RuntimeError) as exc:
        raise AnalysisError("input_path", f"Cannot open input file: {exc}") from exc
    if not size:
        raise AnalysisError("empty_input", "Input file is empty")
    limit = config.max_csv_bytes if kind == "csv" else config.max_capture_bytes
    if size > limit:
        raise AnalysisError(
            "input_limit", f"Input is {size} bytes; limit is {limit} bytes (file is not copied)"
        )
    return resolved


@dataclass(frozen=True, slots=True)
class InputChunk:
    frame: pd.DataFrame
    source_rows: tuple[int, ...]
    source_timestamps: tuple[str | None, ...]
    expected_labels: tuple[int | None, ...]
    bytes_processed: int
    prepared: bool = False
    frames: tuple[dict, ...] = ()
    # An AWID CSV needs its original strings for the frame inspector, but its
    # numeric fields have already been parsed and validated by the CSV reader.
    validated_features: pd.DataFrame | None = None

    @property
    def prepared_frame(self) -> pd.DataFrame | None:
        return self.frame if self.prepared else self.validated_features


@dataclass(frozen=True, slots=True)
class AnalysisChunk:
    inference: InferenceResult | None
    source_rows: tuple[int, ...]
    source_timestamps: tuple[str | None, ...]
    expected_labels: tuple[int | None, ...]
    progress: dict
    frames: tuple[dict, ...] = ()
    raw_csv: pd.DataFrame | None = None

    def rows(self):
        """Only one bounded chunk; consumers must stream instead of collecting."""
        if self.inference is None:
            return
        for prediction, row, timestamp, label in zip(
            self.inference.predictions,
            self.source_rows,
            self.source_timestamps,
            self.expected_labels,
        ):
            yield {
                **asdict(prediction),
                "source_row": row,
                "source_timestamp": timestamp,
                "expected_class_id": label,
                "mode": "offline",
            }
