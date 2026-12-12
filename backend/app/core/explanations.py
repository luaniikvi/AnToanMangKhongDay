"""On-demand explanation of single packets using the loaded model.

Explanations are deliberately *not* produced for every streamed packet: TreeSHAP
costs ~100x a plain `predict_proba` call, so the API explains a bounded window of
real rows that the caller already analysed, on request.
"""

from dataclasses import dataclass

import numpy as np
import pandas as pd

from file_manager import ID_TO_LABEL

from . import explain
from .errors import InputValidationError, PredictionError


@dataclass(frozen=True, slots=True)
class ExplainedRow:
    index: int
    class_id: int
    predicted_label: str
    prediction_score: float
    base_value: float
    raw_margin: float
    features: tuple[dict, ...]
    families: tuple[dict, ...]
    available_features: int

    def to_dict(self) -> dict:
        return {
            "index": self.index, "class_id": self.class_id, "predicted_label": self.predicted_label,
            "prediction_score": self.prediction_score, "base_value": self.base_value,
            "raw_margin": self.raw_margin, "available_features": self.available_features,
            "features": list(self.features), "families": list(self.families),
        }


def _as_shap_matrix(values: np.ndarray, rows: int, parts: int) -> np.ndarray:
    """Normalise LightGBM's ragged/legacy contribution payload to (rows, parts)."""
    flat = np.asarray(values, dtype=np.float64)
    if flat.ndim != 2:
        raise PredictionError("Unexpected contribution tensor rank from the model")
    if flat.shape == (rows, parts):
        return flat
    if flat.shape[0] % rows == 0 and flat.shape[1] == parts:
        return flat.reshape(-1, parts)
    if flat.shape[1] % rows == 0:
        return flat.reshape(rows, -1)[:, :parts]
    raise PredictionError("Contribution payload does not match the explained row count")


def explain_features(engine, frame: pd.DataFrame, *, limit: int = explain.MAX_EXPLAINED_ROWS) -> dict:
    """Explain up to `limit` real rows of an already-prepared feature frame.

    The frame must contain exactly the model's feature columns; it is the same
    frame shape the inference path produces, so no second validator is needed.
    """
    if not isinstance(frame, pd.DataFrame) or frame.empty:
        raise InputValidationError("Explanations require a non-empty feature frame")
    if len(frame) > limit:
        frame = frame.iloc[:limit]
    engine.load()
    schema = engine.schema
    if tuple(frame.columns) != schema.names:
        raise InputValidationError("Explanation input must use the model's exact feature order")
    model = engine._model
    features = list(schema.names)
    parts = len(features) + 1  # + base value
    classes = len(engine._class_ids)
    with engine._predict_lock:
        try:
            probabilities = np.asarray(model.predict_proba(frame, num_threads=engine.config.cpu_threads),
                                       dtype=np.float64)
            contributions = model.booster_.predict(frame, pred_contrib=True,
                                                  num_threads=engine.config.cpu_threads)
        except Exception as exc:  # model/runtime failure must not fabricate a result
            raise PredictionError(f"Explanation failed: {exc}") from exc
    matrix = _as_shap_matrix(contributions, len(frame), classes * parts)
    if probabilities.shape != (len(frame), classes):
        raise PredictionError("Model returned invalid probability dimensions during explanation")
    observed = frame.notna().sum(axis=1).to_numpy()
    rows = []
    for position in range(len(frame)):
        scores = probabilities[position]
        winner = int(np.argmax(scores))
        class_id = engine._class_ids[winner]
        block = matrix[position, winner * parts:(winner + 1) * parts]
        values, base = block[:len(features)], float(block[-1])
        available = int(observed[position])
        rows.append(ExplainedRow(
            index=position, class_id=class_id, predicted_label=ID_TO_LABEL[class_id],
            prediction_score=float(scores[winner]), base_value=base,
            raw_margin=float(base + values.sum()), available_features=available,
            features=tuple(explain.summarise(values, features)),
            families=tuple(explain.family_totals(values, features)),
        ))
    return {"version": explain.VERSION, "method": "exact_tree_shap", "explained_rows": len(rows),
            "feature_count": len(features), "top_features": explain.TOP_FEATURES,
            "units": "log-odds margin (not probability)", "rows": [row.to_dict() for row in rows]}
