"""Supervised flow classifier. Shares neither data nor artifacts with AWID.

Only the internally published, versioned LightGBM text model can be loaded.
No user-supplied path or pickle is accepted by the API.
"""

import hashlib
import json
import math
import re
import threading
from copy import deepcopy
from pathlib import Path

import numpy as np

from ..config import PROJECT_ROOT
from ..services.path_safety import linked

MODEL_DIR = PROJECT_ROOT / "saved_models" / "network"
PROTOCOLS = ("TCP", "UDP", "ICMP", "ICMPv6")
COUNTERS = ("fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes", "retransmissions")
MEASURES = (
    "duration", "length_min", "length_max", "length_mean", "length_std",
    "active_time", "idle_time",
)
OPTIONAL = (
    "iat_mean", "iat_std", "iat_min", "iat_max", "packets_per_second",
    "bytes_per_second", "syn_ack_ratio", "upload_download_ratio",
)
FLAGS = ("SYN", "ACK", "FIN", "RST", "PSH", "URG", "ECE", "CWR")
FLOW_COLUMNS = ("protocol", *COUNTERS, *MEASURES, *OPTIONAL, "flags")
FEATURES = (
    *COUNTERS, *MEASURES, *OPTIONAL, *(f"flag_{k}" for k in FLAGS),
    *(f"is_{k}" for k in PROTOCOLS),
)
SCHEMA = {
    "version": 1,
    "features": list(FEATURES),
    "nullable": list(OPTIONAL),
    "dtype": "float32",
    "missing": "NaN (native LightGBM)",
    "units": "seconds, frame bytes, packets, rates per second, dimensionless ratios",
    "orientation": "first observed sender",
    "std": "population",
    "idle_gap_seconds": 1,
    "encoding": "protocol one-hot; counts per TCP flag",
}
SCHEMA_CHECKSUM = hashlib.sha256(json.dumps(SCHEMA, sort_keys=True).encode()).hexdigest()
LIMITATIONS = [
    "Điểm phân lớp chưa được hiệu chuẩn. Cần đối chiếu với bằng chứng gói tin.",
    "Chỉ đánh giá luồng đã kết thúc thuộc các giao thức có trong tập huấn luyện.",
    "Thiếu một chiều, khác thời gian chờ hoặc khác loại đóng gói có thể làm thay đổi kết quả.",
]
VERSION_PATTERN = re.compile(r"\d{8}T\d{6}Z-[a-f0-9]{12}")


def _number(value, *, nullable=False, counter=False):
    if nullable and (value is None or value == ""):
        return math.nan
    if isinstance(value, bool):
        raise ValueError("Boolean value in a numeric feature")
    val = float(value)
    if not math.isfinite(val) or not 0 <= val <= np.finfo(np.float32).max:
        raise ValueError("Negative, non-finite or out-of-range flow measurement")
    if counter and not val.is_integer():
        raise ValueError("Packet, byte and flag counts must be integers")
    return val


def flow_vector(row: dict) -> np.ndarray:
    """Shared mapping. Extra keys (including addresses and labels) are ignored."""
    protocol = row["protocol"]
    if protocol not in PROTOCOLS:
        raise ValueError("Unsupported transport protocol")
    flags = row["flags"]
    if isinstance(flags, str):
        flags = json.loads(flags)
    if not isinstance(flags, dict):
        raise ValueError("flags must be an object of TCP flag counts")
    counts = [_number(row[k], counter=True) for k in COUNTERS]
    measures = [_number(row[k]) for k in MEASURES]
    optional = [_number(row[k], nullable=True) for k in OPTIONAL]
    flag_counts = [_number(flags.get(k, 0), counter=True) for k in FLAGS]
    if counts[0] < 1 or counts[2] <= 0 or bool(counts[1]) != bool(counts[3]):
        raise ValueError("Inconsistent forward/backward counts")
    if max(*flag_counts, counts[4]) > counts[0] + counts[1]:
        raise ValueError("A flag or retransmission count exceeds the packet count")
    if protocol != "TCP" and (any(flag_counts) or counts[4]):
        raise ValueError("Non-TCP flow with TCP counters")
    if not measures[1] <= measures[3] <= measures[2]:
        raise ValueError("Inconsistent frame length statistics")
    return np.asarray(
        [*counts, *measures, *optional, *flag_counts, *(protocol == p for p in PROTOCOLS)],
        dtype=np.float32,
    )


def _read(path: Path, limit: int, expected_hash=None) -> bytes:
    if linked(path) or not path.is_file() or not 0 < path.stat().st_size <= limit:
        raise ValueError(f"Invalid artifact: {path.name}")
    with path.open("rb") as stream:
        contents = stream.read(limit + 1)
    if len(contents) > limit or (expected_hash and hashlib.sha256(contents).hexdigest() != expected_hash):
        raise ValueError(f"Artifact size or checksum mismatch: {path.name}")
    return contents


def _load():
    import lightgbm as lgb

    if linked(MODEL_DIR.parent) or linked(MODEL_DIR):
        raise ValueError("Linked model directory")
    manifest = json.loads(_read(MODEL_DIR / "current.json", 4096))
    version = manifest["version"]
    if not VERSION_PATTERN.fullmatch(version) or linked(MODEL_DIR / version):
        raise ValueError("Invalid model version")

    def read(name, limit=1_048_576):
        digest = manifest["sha256"][name]
        if not re.fullmatch("[a-f0-9]{64}", digest):
            raise ValueError("Invalid artifact checksum")
        return _read(MODEL_DIR / version / name, limit, digest)

    if json.loads(read("feature_schema.json")) != SCHEMA:
        raise ValueError("Flow feature schema mismatch")
    meta = json.loads(read("training_meta.json"))
    evaluation = json.loads(read("evaluation.json"))
    labels = meta["classes"]
    if (meta["version"] != version or meta["schema_checksum"] != SCHEMA_CHECKSUM
            or not isinstance(labels, list) or not 2 <= len(labels) <= 32
            or any(not isinstance(c, str) or not c.strip() for c in labels)
            or len(set(labels)) != len(labels) or labels[0] != meta["normal_label"]
            or not meta["protocols"] or not set(meta["protocols"]) <= set(PROTOCOLS)
            or evaluation["classes"] != labels or evaluation["version"] != version
            or len(evaluation["confusion_matrix"]) != len(labels)):
        raise ValueError("Invalid model metadata")
    json.dumps([meta, evaluation], allow_nan=False)
    booster = lgb.Booster(model_str=read("model.txt", 64 * 1024**2).decode())
    if tuple(booster.feature_name()) != FEATURES or booster.num_model_per_iteration() != len(labels):
        raise ValueError("Model incompatible with class or feature order")
    return booster, {
        **meta, "ready": True, "status": "ready", "message": "Đã nạp mô hình luồng mạng.",
        "evaluation": evaluation, "model_checksum": manifest["sha256"]["model.txt"],
    }


class NetworkModel:
    """One version per process. Restart explicitly after training or rollback."""

    def __init__(self):
        self._lock = threading.RLock()
        self._booster = None
        self._info = {
            "ready": False, "status": "untrained", "algorithm": "LightGBM",
            "message": "Chưa có mô hình mạng đã huấn luyện. Các quy tắc vẫn hoạt động.",
            "features": list(FEATURES), "schema_checksum": SCHEMA_CHECKSUM,
            "dataset": None, "version": None, "classes": [], "evaluation": None,
            "limitations": LIMITATIONS,
        }
        try:
            if (MODEL_DIR / "current.json").exists():
                self._booster, ready = _load()
                self._info.update(ready)
        except Exception as exc:
            self._disable(exc)

    def _disable(self, exc):
        self._booster = None
        self._info.update(
            status="invalid", ready=False,
            message=f"Không thể sử dụng mô hình mạng ({type(exc).__name__}). Kiểm tra tệp và lược đồ.",
        )

    def status(self) -> dict:
        with self._lock:
            return deepcopy(self._info)

    def _batch(self, flows):
        vectors, ids = [], []
        for flow in flows:
            if flow.get("protocol") not in self._info["protocols"] or not flow.get("flow_id"):
                continue
            try:
                vectors.append(flow_vector(flow))
            except (ValueError, KeyError, TypeError, OverflowError):
                continue  # insufficient input; do not infer a benign label
            ids.append(flow["flow_id"])
        if not vectors:
            return []
        matrix = np.stack(vectors)
        scores = self._booster.predict(matrix, num_threads=2)
        classes = self._info["classes"]
        if (scores.shape != (len(ids), len(classes)) or not np.isfinite(scores).all()
                or np.any(scores < 0) or np.any(scores > 1)
                or not np.allclose(scores.sum(axis=1), 1)):
            raise ValueError("Invalid model output")
        winners = scores.argmax(axis=1)
        # Only explain flagged flows. Last value is the expected raw class margin.
        suspects = np.flatnonzero(winners)
        explanations = {}
        if len(suspects):
            contributions = self._booster.predict(
                matrix[suspects], pred_contrib=True, num_threads=2
            ).reshape(len(suspects), len(classes), len(FEATURES) + 1)
            if not np.isfinite(contributions).all():
                raise ValueError("Invalid TreeSHAP contributions")
            for i, data in zip(suspects, contributions, strict=True):
                values = data[winners[i]]
                top = np.argsort(-np.abs(values[:-1]), kind="stable")[:5]
                explanations[i] = {
                    "explanation": [
                        {
                            "feature": FEATURES[j],
                            "value": None if np.isnan(matrix[i, j]) else float(matrix[i, j]),
                            "contribution": float(values[j]),
                        } for j in top
                    ],
                    "expected_margin": float(values[-1]), "raw_margin": float(values.sum()),
                    "other_contributions": float(values[:-1].sum() - values[top].sum()),
                    "explanation_method": "TreeSHAP (raw margin)",
                }
        return [
            {
                "flow_id": ids[i], "version": self._info["version"],
                "label": classes[k], "score": float(scores[i, k]), "is_anomaly": bool(k),
                **explanations.get(i, {"explanation": []}),
            }
            for i, k in enumerate(winners)
        ]

    def predict(self, flows: list[dict]) -> list[dict]:
        with self._lock:
            if self._booster is None:
                return []
            try:
                result = []
                for offset in range(0, len(flows), 256):
                    result.extend(self._batch(flows[offset:offset + 256]))
                return result
            except Exception as exc:
                self._disable(exc)
                return []


_instance = None
_instance_lock = threading.Lock()


def get_network_model() -> NetworkModel:
    global _instance
    with _instance_lock:
        if _instance is None:
            _instance = NetworkModel()
        return _instance
