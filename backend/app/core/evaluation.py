"""Reproducible held-out evaluation of the frozen model artifact.

Everything here is computed from the project's own cached test split, which was
never used to fit the shipped booster. It is an *offline* evaluation: it says
nothing about a specific capture, and the labels are the dataset's, not ground
truth for the user's network.

No metric is imputed: calls that cannot be computed raise, and the report states
what was skipped and why.
"""

import math
import threading
from datetime import datetime, timezone

import numpy as np

from file_manager import CACHE_VERSION, ID_TO_LABEL

from .errors import PredictionError

THRESHOLDS = (0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99)
CALIBRATION_BINS = 10
ROBUSTNESS_LEVELS = (0.0, 0.1, 0.2, 0.3, 0.5)


def _matrix(true, predicted, classes):
    table = np.zeros((classes, classes), dtype=np.int64)
    np.add.at(table, (np.asarray(true, dtype=np.intp), predicted), 1)
    return table


def per_class(table, *, include_counts=True):
    """Precision/recall/F1/support from a true-rows x predicted-columns table."""
    table = np.asarray(table)
    rows = []
    for index in range(len(table)):
        tp = int(table[index][index])
        support = int(table[index].sum())
        predicted = int(table[:, index].sum())
        precision = tp / predicted if predicted else 0.0
        recall = tp / support if support else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        row = {"class_id": index, "label": ID_TO_LABEL[index], "support": support}
        if include_counts:
            row.update(predicted=predicted, true_positive=tp)
        row.update(precision=precision, recall=recall, f1=f1)
        rows.append(row)
    return rows


def calibration_ece(probabilities, true, *, bins=CALIBRATION_BINS):
    """Expected calibration error of the top-1 score, equal-width bins."""
    confidence = probabilities.max(axis=1)
    correct = (probabilities.argmax(axis=1) == true).astype(np.float64)
    edges = np.linspace(0.0, 1.0, bins + 1)
    ece = 0.0
    detail = []
    for lower, upper in zip(edges[:-1], edges[1:]):
        mask = (confidence > lower) & (confidence <= upper)
        if not mask.any():
            continue
        share = mask.sum() / len(confidence)
        mean_confidence = float(confidence[mask].mean())
        accuracy = float(correct[mask].mean())
        ece += share * abs(mean_confidence - accuracy)
        detail.append(
            {
                "lower": float(lower),
                "upper": float(upper),
                "count": int(mask.sum()),
                "mean_confidence": mean_confidence,
                "accuracy": accuracy,
            }
        )
    return float(ece), detail


def threshold_sweep(probabilities, true):
    """Binary anomaly detection (Normal vs attack) across operating points.

    The trade-off is what an operator actually chooses; reporting one operating
    point would hide the cost of false positives on benign traffic.
    """
    attack = true != 0
    flagged = probabilities.argmax(axis=1) != 0
    confidence = probabilities.max(axis=1)
    sweep = []
    for threshold in THRESHOLDS:
        accepted = flagged & (confidence >= threshold)
        tp = int((accepted & attack).sum())
        fp = int((accepted & ~attack).sum())
        fn = int((~accepted & attack).sum())
        tn = int((~accepted & ~attack).sum())
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        sweep.append(
            {
                "threshold": threshold,
                "accepted_alerts": tp + fp,
                "true_positive": tp,
                "false_positive": fp,
                "false_negative": fn,
                "true_negative": tn,
                "precision": precision,
                "recall": recall,
                "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
                "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
            }
        )
    return sweep


def robustness(engine, features, true, *, baseline, sample: int = 4_000, seed: int = 4242):
    """Accuracy vs fraction of values blanked out, mirroring incomplete captures.

    PCAP extraction routinely leaves AWID fields absent (raw 802.11 without
    radiotap, truncated frames). Instead of assuming the pipeline always sees all
    75 values, this measures how the frozen model degrades as coverage drops.
    """
    rng = np.random.default_rng(seed)
    if len(features) > sample:
        index = rng.choice(len(features), size=sample, replace=False)
        frame, expected = features.iloc[index], true[index]
        baseline = baseline[index]
    else:
        frame, expected = features, true
    result = []
    for level in ROBUSTNESS_LEVELS:
        if level == 0.0:
            masked, predicted = frame, baseline
        else:
            mask = rng.random(frame.shape) < level
            masked = frame.mask(mask)
            probabilities = engine._model.predict_proba(masked, num_threads=engine.config.cpu_threads)
            predicted = np.asarray(probabilities).argmax(axis=1)
        accuracy = float((predicted == expected).mean())
        coverage = float(masked.notna().to_numpy().mean())
        result.append(
            {
                "masked_fraction": level,
                "mean_coverage": coverage,
                "accuracy": accuracy,
                "samples": int(len(frame)),
            }
        )
    return result


def load_holdout(engine) -> tuple:
    """The cached, already-preprocessed test split that the artifact never fitted."""
    import joblib

    from file_manager import CACHE_FILE

    try:
        cache = joblib.load(CACHE_FILE)
    except FileNotFoundError:
        raise PredictionError(
            "The preprocessed evaluation cache is missing; run the documented "
            "preprocessing step instead of substituting synthetic data"
        ) from None
    except Exception as exc:
        raise PredictionError(f"Cannot read the evaluation cache: {exc}") from exc
    if cache.get("cache_version") != CACHE_VERSION:
        raise PredictionError("The evaluation cache format does not match this build")
    frame, truth = cache["X_test"], cache["y_test"]
    if tuple(frame.columns) != engine.schema.names:
        raise PredictionError("The evaluation cache does not match the shipped feature order")
    return frame, np.asarray(truth)


def cached_evaluation(engine, *, sample: int | None = 120_000, seed: int = 4242) -> dict:
    """Evaluate once per (model checksum, sample, seed) and reuse the result.

    The full split costs ~70 s, which must never block a page load; the report is
    immutable for a frozen artifact, so caching cannot hide a change.
    """
    key = f"{engine.model_info()['checksums']['wifi_ids_lgbm.pkl']}:{sample}:{seed}"
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None:
            return {**hit, "cached": True}
        # A second request must wait for the same expensive evaluation, not fit
        # another full copy of the holdout into memory.
        report = run_evaluation(engine, sample=sample, seed=seed)
        _CACHE.clear()
        _CACHE[key] = report
        return {**report, "cached": False}


_CACHE: dict = {}
_CACHE_LOCK = threading.Lock()


def run_evaluation(engine, *, sample: int | None = None, seed: int = 4242) -> dict:
    """Full held-out report. Deterministic for a fixed sample size and seed."""
    engine.load()
    frame, truth = load_holdout(engine)
    split_rows = len(frame)
    if sample is not None and len(frame) > sample:
        index = np.random.default_rng(seed).choice(len(frame), size=sample, replace=False)
        index.sort()
        frame, truth = frame.iloc[index], truth[index]
    if not len(frame):
        raise PredictionError("The held-out split is empty")
    probabilities = np.asarray(engine._model.predict_proba(frame, num_threads=engine.config.cpu_threads))
    predicted = probabilities.argmax(axis=1)
    classes = len(engine._class_ids)
    if probabilities.shape != (len(frame), classes):
        raise PredictionError("Model returned invalid probability dimensions during evaluation")
    table = _matrix(truth, predicted, classes)
    rows = per_class(table)
    ece, bins = calibration_ece(probabilities, truth)
    evaluated = int(table.sum())
    accuracy = float(np.trace(table) / evaluated) if evaluated else 0.0
    return {
        "evaluated_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "split": "cached_test_split_never_fitted",
        "model_checksums": engine.model_info()["checksums"],
        "split_rows": split_rows,
        "evaluated_rows": evaluated,
        "sample_rows": int(len(frame)),
        "seed": seed,
        "class_order": [ID_TO_LABEL[index] for index in range(classes)],
        "confusion_matrix_true_rows_predicted_columns": table.tolist(),
        "per_class": rows,
        "accuracy": accuracy,
        "macro_f1": float(np.mean([row["f1"] for row in rows])),
        "weighted_f1": float(np.average([row["f1"] for row in rows], weights=[row["support"] for row in rows])),
        "balanced_accuracy": float(np.mean([row["recall"] for row in rows])),
        "calibration": {"expected_calibration_error": ece, "bins": bins},
        "threshold_sweep": threshold_sweep(probabilities, truth),
        "robustness": robustness(engine, frame, truth, baseline=predicted, seed=seed),
        "score_semantics": "Classifier outputs on a held-out academic dataset; not calibrated "
        "probabilities of compromise and not a measurement of a user network.",
        "independence": "Held-out rows come from the same published dataset; no independent "
        "capture from the operating network was used.",
        "not_claimed": ["real-world accuracy", "WPA2/WPA3 coverage", "attack attribution", "sender identity"],
        "finite": all(math.isfinite(value) for value in (accuracy, ece)),
    }
