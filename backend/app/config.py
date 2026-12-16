"""Shared resource paths and inference limits."""

import math
import os
from dataclasses import dataclass
from numbers import Real
from pathlib import Path

MIB = 1024 * 1024
MODEL_FEATURE_COUNT = 75
AWID_FIELD_COUNT = 154
AWID_WIDTHS = (AWID_FIELD_COUNT, AWID_FIELD_COUNT + 1)
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEMO_CSV = PROJECT_ROOT / "work/demo-offline/02-Doi-chieu/06-nhan-goc.csv"


def csv_upload_limit():
    """Single offline default for the service, desktop and local file reader."""
    try:
        size = int(os.getenv("WIFI_SENTINEL_CSV_MIB", "384"))
        if 1 <= size <= 512:
            return size * MIB
    except ValueError:
        pass
    raise ValueError("WIFI_SENTINEL_CSV_MIB phải là số nguyên từ 1 đến 512 MiB.")


@dataclass(frozen=True, slots=True)
class InferenceConfig:
    cpu_threads: int = 2
    batch_size: int = 512
    max_response_rows: int = 50_000
    confidence_threshold: float = 0.60
    minimum_present_features: int = 1

    def __post_init__(self):
        for name, lower, upper in (
            ("cpu_threads", 1, 4),
            ("batch_size", 1, 4096),
            ("max_response_rows", 1, 50_000),
            ("minimum_present_features", 1, MODEL_FEATURE_COUNT),
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not lower <= value <= upper:
                raise ValueError(f"{name} must be an integer in [{lower}, {upper}]")
        if (
            isinstance(self.confidence_threshold, bool)
            or not isinstance(self.confidence_threshold, Real)
            or not math.isfinite(self.confidence_threshold)
            or not 0 <= self.confidence_threshold <= 1
        ):
            raise ValueError("confidence_threshold must be in [0, 1]")
