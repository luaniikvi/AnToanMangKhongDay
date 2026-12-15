"""Read-only, bounded inference using the project's existing LightGBM model.

No training, capture, alert simulation, API or dataset download occurs here.
"""

import hashlib
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

import numpy as np
import pandas as pd

from file_manager import (
    FEATURES_PATH,
    ID_TO_LABEL,
    MODEL_PATH,
    load_model_for_inference,
)

from ..config import InferenceConfig
from .errors import ArtifactError, InputValidationError, PredictionError
from .feature_schema import FeatureSchema
from .preprocessing import prepare_named_features, prepare_raw_awid, require_frame


def sha256_file(path: str | Path) -> str:
    with open(path, "rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def artifact_checksums() -> dict[str, str]:
    return {Path(path).name: sha256_file(path) for path in (MODEL_PATH, FEATURES_PATH)}


@dataclass(frozen=True, slots=True)
class Prediction:
    row_index: int
    class_id: int | None
    predicted_label: str | None
    prediction_score: float | None
    class_probabilities: dict[str, float] | None
    status: str
    available_features: int
    feature_coverage: float
    timestamp: str


@dataclass(frozen=True, slots=True)
class InferenceResult:
    mode: str
    timestamp: str
    model_checksum: str
    feature_schema_checksum: str
    total_samples: int
    predicted_samples: int
    inference_time_ms: float
    processing_time_ms: float
    predictions: tuple[Prediction, ...]
    # Only the exact float32 input, never serialized in the public response.
    vectors: bytes = field(default=b"", repr=False, compare=False)

    def to_dict(self) -> dict:
        result = asdict(self)
        result.pop("vectors")
        return result


class InferenceEngine:
    """One load per instance; the application uses get_inference_engine()."""

    def __init__(self, config: InferenceConfig | None = None):
        self.config = config or InferenceConfig()
        self._load_lock = threading.RLock()
        self._predict_lock = threading.Lock()
        self._model = None
        self._schema: FeatureSchema | None = None
        self._class_ids: tuple[int, ...] = ()
        self._metadata: dict = {}
        self._checksums: dict[str, str] = {}
        self._artifact_load_time_ms: float | None = None
        self._artifact_load_count = 0

    def load(self) -> "InferenceEngine":
        with self._load_lock:
            if self._model is not None:
                return self
            load_started = time.perf_counter()
            try:
                before = artifact_checksums()
                model, names, metadata = load_model_for_inference()
                schema = FeatureSchema.from_artifact(names)
                classes = np.asarray(model.classes_)
                if classes.ndim != 1 or len(classes) != 4:
                    raise ArtifactError("Model must expose four class IDs")
                class_ids = tuple(int(value) for value in classes)
                if any(value != raw for value, raw in zip(class_ids, classes)) or set(class_ids) != set(
                    ID_TO_LABEL
                ):
                    raise ArtifactError("Model classes do not match the project's label mapping")
                if int(model.n_features_in_) != len(schema.names):
                    raise ArtifactError("Model and feature artifact disagree about feature count")
                model_names = tuple(model.booster_.feature_name())
                if model_names != schema.names:
                    raise ArtifactError("Model and feature artifact disagree about feature order")
                if before != artifact_checksums():
                    raise ArtifactError("An artifact changed while the model was being loaded")
                # In-memory runtime limit only; never dump or rewrite this model.
                model.set_params(n_jobs=self.config.cpu_threads)
            except ArtifactError:
                raise
            except Exception as exc:
                raise ArtifactError(f"Cannot load the supplied trusted model: {exc}") from exc
            self._schema = schema
            self._class_ids = class_ids
            self._metadata = dict(metadata)
            self._checksums = before
            self._model = model
            self._artifact_load_time_ms = (time.perf_counter() - load_started) * 1000
            self._artifact_load_count += 1
        return self

    @property
    def schema(self) -> FeatureSchema:
        self.load()
        assert self._schema is not None
        return self._schema

    def model_info(self) -> dict:
        schema = self.schema
        return {
            "algorithm": type(self._model).__name__,
            "status": "loaded",
            "dataset": "AWID 2 / AWID-CLS-R",
            "checksums": dict(self._checksums),
            "schema": schema.as_dict(),
            "classes": [{"class_id": value, "label": ID_TO_LABEL[value]} for value in self._class_ids],
            "runtime_cpu_threads": self.config.cpu_threads,
            "artifact_load_time_ms": self._artifact_load_time_ms,
            "artifact_load_count": self._artifact_load_count,
            "artifact_load_scope": "Successful engine artifact hashing/deserialization/schema validation/runtime configuration; excludes Python/library import and web startup. Measured once per engine.",
            "batch_size": self.config.batch_size,
            "confidence_threshold": self.config.confidence_threshold,
            "minimum_present_features": self.config.minimum_present_features,
            "score_semantics": "Uncalibrated classifier score; not a probability of compromise.",
            "recorded_training_metadata": dict(self._metadata),
            "independent_evaluation_performed": False,
            "pcap_extraction_verified": False,
            "pcap_verification_scope": "Independent capture/AWID CSV parity pending; offline schema/type and contract tests are separate evidence.",
            "live_capture_verified": False,
        }

    def predict_one(self, raw_values: Sequence, *, mode: str = "offline") -> InferenceResult:
        if isinstance(raw_values, (str, bytes)):
            raise InputValidationError("A single sample must be a sequence of AWID values")
        try:
            values = list(raw_values)
        except TypeError as exc:
            raise InputValidationError("A single sample must be a sequence of AWID values") from exc
        return self.predict_raw(pd.DataFrame([values]), mode=mode)

    def predict_raw(self, frame: pd.DataFrame, *, mode: str = "offline") -> InferenceResult:
        return self._predict(frame, prepared=False, mode=mode)

    def predict_features(self, frame: pd.DataFrame, *, mode: str = "offline") -> InferenceResult:
        """Only named, schema-compatible features; not evidence of a verified extractor."""
        return self._predict(frame, prepared=True, mode=mode)

    def explain(self, vector: bytes, scores: dict) -> dict:
        from .explanations import explain_row

        schema = self.schema
        with self._predict_lock:
            return explain_row(
                self._model.booster_, schema, self._class_ids, self.config.cpu_threads, vector, scores
            )

    def _predict(self, frame: pd.DataFrame, *, prepared: bool, mode: str) -> InferenceResult:
        if not isinstance(mode, str) or mode not in {"offline", "replay", "live"}:
            raise InputValidationError("mode must be offline, replay or live")
        require_frame(frame)
        if len(frame) > self.config.max_response_rows:
            raise InputValidationError("Response row limit exceeded; consume smaller chunks")
        schema = self.schema
        started = time.perf_counter()
        timestamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        predictions = []
        vectors = bytearray()
        inference_ms = 0.0
        predicted_count = 0
        prepare = prepare_named_features if prepared else prepare_raw_awid
        for offset in range(0, len(frame), self.config.batch_size):
            features = prepare(frame.iloc[offset : offset + self.config.batch_size], schema)
            matrix = features.to_numpy(dtype="<f4", copy=False)
            vectors.extend(matrix.tobytes())
            observed = matrix.shape[1] - np.count_nonzero(np.isnan(matrix), axis=1)
            valid = observed >= self.config.minimum_present_features
            valid_positions = np.flatnonzero(valid)
            probabilities = None
            if len(valid_positions):
                with self._predict_lock:
                    before_prediction = time.perf_counter()
                    try:
                        probabilities = np.asarray(
                            self._model.predict_proba(
                                features
                                if len(valid_positions) == len(features)
                                else features.iloc[valid_positions],
                                num_threads=self.config.cpu_threads,
                                validate_features=True,
                            ),
                            dtype=np.float64,
                        )
                    except Exception as exc:
                        raise PredictionError(f"Model prediction failed: {exc}") from exc
                    inference_ms += (time.perf_counter() - before_prediction) * 1000
                expected = (len(valid_positions), len(self._class_ids))
                if probabilities.shape != expected or not np.isfinite(probabilities).all():
                    raise PredictionError("Model returned invalid probability dimensions or non-finite values")
                if (
                    (probabilities < 0).any()
                    or (probabilities > 1).any()
                    or not np.allclose(probabilities.sum(axis=1), 1.0, atol=1e-6)
                ):
                    raise PredictionError("Model probabilities must be in [0, 1] and sum to 1")
                predicted_count += len(valid_positions)
            probability_row = 0
            for position, available in enumerate(observed):
                if not valid[position]:
                    result = Prediction(
                        offset + position,
                        None,
                        None,
                        None,
                        None,
                        "insufficient_data",
                        int(available),
                        float(available / len(schema.names)),
                        timestamp,
                    )
                else:
                    assert probabilities is not None
                    scores = probabilities[probability_row]
                    probability_row += 1
                    winner = int(np.argmax(scores))
                    class_id = self._class_ids[winner]
                    score = float(scores[winner])
                    result = Prediction(
                        offset + position,
                        class_id,
                        ID_TO_LABEL[class_id],
                        score,
                        {
                            ID_TO_LABEL[value]: float(scores[index])
                            for index, value in enumerate(self._class_ids)
                        },
                        "low_confidence" if score < self.config.confidence_threshold else "predicted",
                        int(available),
                        float(available / len(schema.names)),
                        timestamp,
                    )
                predictions.append(result)
        return InferenceResult(
            mode,
            timestamp,
            self._checksums[Path(MODEL_PATH).name],
            schema.checksum,
            len(frame),
            predicted_count,
            inference_ms,
            (time.perf_counter() - started) * 1000,
            tuple(predictions),
            bytes(vectors),
        )


_shared_engine: InferenceEngine | None = None
_shared_lock = threading.Lock()


def get_inference_engine() -> InferenceEngine:
    """The API and desktop share the same lazily loaded model."""
    global _shared_engine
    with _shared_lock:
        if _shared_engine is None:
            _shared_engine = InferenceEngine()
        return _shared_engine
