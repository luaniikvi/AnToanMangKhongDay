"""Small, dependency-free Phase 1 configuration."""

from dataclasses import dataclass
import math
from numbers import Real
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]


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
            ("minimum_present_features", 1, 75),
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not lower <= value <= upper:
                raise ValueError(f"{name} must be an integer in [{lower}, {upper}]")
        if (isinstance(self.confidence_threshold, bool)
                or not isinstance(self.confidence_threshold, Real)
                or not math.isfinite(self.confidence_threshold)
                or not 0 <= self.confidence_threshold <= 1):
            raise ValueError("confidence_threshold must be in [0, 1]")
