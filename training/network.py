"""Train a flow classifier from labeled, authorized Sentinel exports.

Run with python -m training.network --help. Does not import AWID training code.
"""

import argparse
import csv
import hashlib
import json
import os
import platform
import random
import re
import sys
import tempfile
import time
import tracemalloc
from array import array
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID, uuid4

import lightgbm as lgb
import numpy as np
import sklearn
from sklearn import metrics

from backend.app.config import PROJECT_ROOT
from backend.app.core import network_ai as ai
from backend.app.services.path_safety import linked

SPLITS = ("train", "validation", "test")
SEED = 1729
MAX_ROWS = 500_000
MAX_FILE_BYTES = 512 * 1024**2
REQUIRED = ("group", "flow_id", "label", *ai.FLOW_COLUMNS)


def _checked(text, field, limit=96):
    if not isinstance(text, str) or not text.strip() or len(text) > limit or not text.isprintable():
        raise ValueError(f"Missing or invalid {field}")
    return text.strip()


def _sha(path):
    with path.open("rb") as inp:
        return hashlib.file_digest(inp, "sha256").hexdigest()


def _split(groups, requested):
    """Respect preassigned partitions or choose independent captures before using labels."""
    keys = sorted(set(groups))
    if len(keys) < 3:
        raise ValueError("At least three independent groups are required")
    if not requested:
        random.Random(SEED).shuffle(keys)
        size = max(1, round(len(keys) * 0.2))
        requested = {
            group: "test" if i < size else "validation" if i < 2 * size else "train"
            for i, group in enumerate(keys)
        }
    if set(requested.values()) != set(SPLITS):
        raise ValueError("Expected train, validation and test groups")
    return requested


def prepare(path: Path, normal_label: str):
    """Validate input in one pass, retaining only the numeric matrix and split metadata."""
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_FILE_BYTES:
        raise ValueError("Expected a nonempty, uncompressed CSV up to 512 MiB")
    normal_label = _checked(normal_label, "normal_label")
    checksum = _sha(path)
    vectors, labels, groups = array("f"), [], []
    identities, partitions = {}, {}
    duplicate_ids = 0
    with path.open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream, strict=True)
        headers = reader.fieldnames or []
        missing = set(REQUIRED) - set(headers)
        if missing or len(set(headers)) != len(headers):
            raise ValueError(f"Duplicate or missing CSV columns: {sorted(missing)}")
        for n, row in enumerate(reader, 1):
            if n > MAX_ROWS:
                raise ValueError(f"Input exceeds the {MAX_ROWS} flow limit")
            if None in row or None in row.values():
                raise ValueError(f"Wrong field count on line {reader.line_num}")
            try:
                group = _checked(row["group"], "group")
                flow_id = _checked(row["flow_id"], "flow_id")
                label = _checked(row["label"], "label", 64)
                if "partition" in headers:
                    part = row["partition"].strip().lower()
                    if part not in SPLITS or partitions.setdefault(group, part) != part:
                        raise ValueError("Unknown partition or group spans partitions")
                vector = ai.flow_vector(row)
                if row.get("schema_checksum", ai.SCHEMA_CHECKSUM) != ai.SCHEMA_CHECKSUM:
                    raise ValueError("Schema checksum mismatch")
            except (ValueError, TypeError, OverflowError) as exc:
                raise ValueError(f"CSV line {reader.line_num}: {exc}") from exc
            key = group, flow_id
            digest = hashlib.sha256(vector.tobytes()).digest()
            if key in identities:
                if identities[key] != (digest, label):
                    raise ValueError(f"Conflicting flow identity on line {reader.line_num}")
                duplicate_ids += 1
                continue
            identities[key] = (digest, label)
            vectors.frombytes(vector.tobytes())
            groups.append(group)
            labels.append(label)
    if _sha(path) != checksum:
        raise ValueError("Dataset changed during validation")
    classes = sorted(set(labels))
    if not 2 <= len(classes) <= 32 or normal_label not in classes:
        raise ValueError("Require 2–32 labels including the declared normal label")
    if len({c.casefold() for c in classes}) != len(classes):
        raise ValueError("Merge case variants of the same label")
    classes.insert(0, classes.pop(classes.index(normal_label)))
    indices = {name: i for i, name in enumerate(classes)}
    matrix = np.frombuffer(vectors, dtype=np.float32).reshape(len(labels), len(ai.FEATURES))
    y = np.array([indices[c] for c in labels], dtype=np.int32)
    assignment = _split(groups, partitions)
    # A repeated signature is kept in the earliest partition only. Counts within
    # a partition are retained for distinct flow IDs to preserve their prevalence.
    earliest = {}
    for (digest, _), group in zip(identities.values(), groups, strict=True):
        rank = SPLITS.index(assignment[group])
        earliest[digest] = min(rank, earliest.get(digest, rank))
    keep = {name: [] for name in SPLITS}
    for i, ((digest, _), group) in enumerate(zip(identities.values(), groups, strict=True)):
        part = assignment[group]
        if SPLITS[earliest[digest]] == part:
            keep[part].append(i)
    summary = {
        "dataset_sha256": checksum, "normal_label": normal_label, "classes": classes,
        "input_rows": len(labels) + duplicate_ids, "duplicate_ids_removed": duplicate_ids,
        "cross_partition_duplicates_removed": len(labels) - sum(map(len, keep.values())),
        "split_method": "preassigned groups" if partitions else "seeded group shuffle",
        "seed": SEED, "split": {},
    }
    partitions_data = {}
    for part, retained in keep.items():
        target = y[retained]
        counts = Counter(classes[int(i)] for i in target)
        if set(counts) != set(classes):
            raise ValueError(f"{part} lacks labels after deduplication: {sorted(set(classes) - counts.keys())}")
        values = matrix[retained]
        keys = sorted({groups[i] for i in retained})
        summary["split"][part] = {
            "rows": len(retained), "counts": dict(counts), "groups": len(keys),
            "group_set_sha256": hashlib.sha256(json.dumps(keys).encode()).hexdigest(),
            "missing": dict(zip(ai.FEATURES, np.isnan(values).sum(axis=0).tolist(), strict=True)),
        }
        partitions_data[part] = (values, target)
    train = partitions_data["train"][0]
    summary["protocols"] = [
        name for name in ai.PROTOCOLS if train[:, ai.FEATURES.index("is_" + name)].any()
    ]
    for part, (values, _) in partitions_data.items():
        if any(values[:, ai.FEATURES.index("is_" + name)].any()
               for name in set(ai.PROTOCOLS) - set(summary["protocols"])):
            raise ValueError(f"{part} includes protocols absent from training")
    return partitions_data, summary


def _fit(data, classes):
    train, labels = data["train"]
    valid, valid_labels = data["validation"]
    counts = np.bincount(labels)
    weights = len(labels) / (len(classes) * counts[labels])
    base = {
        "objective": "multiclass", "num_class": len(classes), "metric": "multi_logloss",
        "num_threads": 2, "seed": SEED, "deterministic": True, "force_col_wise": True,
        "verbosity": -1, "learning_rate": 0.08, "min_data_in_leaf": 8,
    }
    training = lgb.Dataset(train, label=labels, weight=weights, feature_name=list(ai.FEATURES))
    validation = lgb.Dataset(valid, label=valid_labels, reference=training)
    best_model, best_score, trials = None, -1, []
    for leaves in (7, 15, 31):
        booster = lgb.train(
            {**base, "num_leaves": leaves}, training, num_boost_round=150,
            valid_sets=[validation], callbacks=[lgb.early_stopping(12, verbose=False)],
        )
        preds = booster.predict(valid, num_threads=2).argmax(axis=1)
        score = float(metrics.f1_score(valid_labels, preds, average="macro", zero_division=0))
        trials.append({"leaves": leaves, "iterations": booster.current_iteration(), "macro_f1": score})
        if score > best_score:
            best_model, best_score = booster, score
    if best_model.feature_importance().sum() == 0:
        raise ValueError("Model learned no splits. Supply more diverse labeled training flows.")
    return best_model, {
        "params": base, "class_weights": "inverse training frequency",
        "selection": "validation macro F1; early stop on validation log loss, patience 12",
        "trials": trials, "selected": max(trials, key=lambda row: row["macro_f1"]),
    }


def _evaluate(booster, test, classes):
    x, y = test
    booster.predict(x[:1], num_threads=2)
    batch_times = []
    probs = np.empty((len(y), len(classes)))
    for i in range(0, len(y), 256):
        started = time.perf_counter()
        probs[i:i + 256] = booster.predict(x[i:i + 256], num_threads=2)
        batch_times.append(time.perf_counter() - started)
    # Measure allocations separately so tracing does not contaminate latency.
    tracemalloc.start()
    try:
        booster.predict(x[:256], num_threads=2)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    pred = probs.argmax(axis=1)
    stats = metrics.classification_report(
        y, pred, output_dict=True, zero_division=0, labels=list(range(len(classes))),
    )
    tn, fp, fn, tp = metrics.confusion_matrix(y != 0, pred != 0, labels=[False, True]).ravel()
    elapsed = sum(batch_times)
    benchmark = {
        "scope": "warm prediction only, up to 256 flows per batch, two threads, excludes SHAP and extraction",
        "batch_count": len(batch_times),
        "latency_ms_per_flow": 1000 * elapsed / len(y),
        "p95_batch_ms": float(np.percentile(batch_times, 95)) * 1000,
        "flows_per_second": len(y) / elapsed,
        "first_batch_peak_python_bytes": peak,
        "test_matrix_bytes": x.nbytes, "model_text_bytes": len(booster.model_to_string().encode()),
    }
    if platform.system() == "Linux":
        import resource
        benchmark["whole_training_process_peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    return {
        "classes": classes, "test_rows": len(y),
        "accuracy": float(metrics.accuracy_score(y, pred)),
        "balanced_accuracy": float(metrics.balanced_accuracy_score(y, pred)),
        "precision": float(tp / (tp + fp)) if tp + fp else None, "recall": float(tp / (tp + fn)),
        "f1": float(2 * tp / (2 * tp + fp + fn)),
        "false_positive_rate": float(fp / (fp + tn)), "false_negative_rate": float(fn / (fn + tp)),
        "roc_auc": float(metrics.roc_auc_score(y != 0, 1 - probs[:, 0])),
        "average_precision": float(metrics.average_precision_score(y != 0, 1 - probs[:, 0])),
        "binary_scope": "all non-normal labels combined, argmax for decisions, 1 - normal score for ranking",
        "macro_f1": stats["macro avg"]["f1-score"], "weighted_f1": stats["weighted avg"]["f1-score"],
        "per_class": {name: stats[str(i)] for i, name in enumerate(classes)},
        "confusion_matrix": metrics.confusion_matrix(y, pred).tolist(),
        "feature_importance": dict(zip(ai.FEATURES, booster.feature_importance("gain").tolist(), strict=True)),
        "benchmark": benchmark,
    }


def _json(value):
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False).encode()


def _publish(model, meta, evaluation):
    """Stage one immutable release, then atomically replace the small pointer."""
    root = ai.MODEL_DIR
    if linked(root.parent) or linked(root) or linked(root / "current.json"):
        raise ValueError("Linked model paths are not allowed")
    files = {
        "model.txt": model.model_to_string().encode(), "training_meta.json": _json(meta),
        "evaluation.json": _json(evaluation), "feature_schema.json": _json(ai.SCHEMA),
    }
    if len(files["model.txt"]) > 64 * 1024**2 or any(
        len(body) > 1024**2 for key, body in files.items() if key != "model.txt"
    ):
        raise ValueError("Release exceeds inference artifact limits")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=root) as stage:
        release = Path(stage) / meta["version"]
        release.mkdir(mode=0o700)
        digests = {}
        for name, body in files.items():
            (release / name).write_bytes(body)
            digests[name] = hashlib.sha256(body).hexdigest()
        manifest = Path(stage) / "current.json"
        manifest.write_bytes(_json({"version": meta["version"], "sha256": digests}))
        release.rename(root / meta["version"])
        os.replace(manifest, root / manifest.name)


def train(path, *, dataset, source, license_note, normal_label, validate_only=False):
    provenance = {
        "dataset": _checked(dataset, "dataset", 256), "source": _checked(source, "source", 512),
        "license": _checked(license_note, "license", 512),
    }
    data, summary = prepare(Path(path), normal_label)
    if validate_only:
        return {**provenance, **summary}
    model, tuning = _fit(data, summary["classes"])
    evaluation = _evaluate(model, data["test"], summary["classes"])
    stamp = datetime.now(timezone.utc)
    version = f"{stamp:%Y%m%dT%H%M%SZ}-{uuid4().hex[:12]}"
    meta = {
        **provenance, **summary, "tuning": tuning, "version": version, "trained_at": stamp.isoformat(),
        "schema_checksum": ai.SCHEMA_CHECKSUM, "lightgbm": lgb.__version__,
        "sklearn": sklearn.__version__, "numpy": np.__version__, "platform": platform.system(),
    }
    evaluation["version"] = version
    _publish(model, meta, evaluation)
    return {**meta, "evaluation": evaluation}


FIELDS = ("group", "job_id", "flow_id", "label", "schema_checksum", *ai.FLOW_COLUMNS)


def _rows(client, job_id):
    job = client.get(f"/api/analysis/jobs/{job_id}")
    if job["status"] != "complete":
        raise ValueError(f"Job {job_id} is not complete")
    offset = 0
    group = job.get("source_sha256") or job_id
    if not re.fullmatch("[a-f0-9]{32}|[a-f0-9]{64}", group):
        raise ValueError("Invalid job identity")
    while True:
        page = client.get(f"/api/jobs/{job_id}/network/flows", offset=offset, limit=200)
        if not page["items"]:
            raise ValueError(f"Missing flow records for {job_id}")
        for flow in page["items"]:
            if not re.fullmatch(r"F\d+", flow["flow_id"]):
                raise ValueError("Invalid flow identity")
            ai.flow_vector(flow)  # reject invalid data before adding a row
            row = {name: flow[name] for name in ai.FLOW_COLUMNS}
            row["flags"] = json.dumps(row["flags"], separators=(",", ":"))
            yield {
                **row, "job_id": job_id, "group": group, "label": "", "flow_id": flow["flow_id"],
                "schema_checksum": ai.SCHEMA_CHECKSUM,
            }
        offset += len(page["items"])
        if offset >= page["total"]:
            return


def export(client, jobs, destination):
    destination = destination.resolve()
    if not destination.is_relative_to(PROJECT_ROOT) or destination.suffix.lower() != ".csv":
        raise ValueError("Select a new CSV inside the project")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(destination)
    count = 0
    with tempfile.TemporaryDirectory(dir=destination.parent) as directory:
        staged = Path(directory) / "flows.csv"
        with staged.open("w", newline="", encoding="utf-8-sig") as stream:
            writer = csv.DictWriter(stream, fieldnames=FIELDS)
            writer.writeheader()
            for job in dict.fromkeys(UUID(key).hex for key in jobs):
                for row in _rows(client, job):
                    writer.writerow(row)
                    count += 1
        destination.hardlink_to(staged)  # atomic publish, never replace an existing annotation file
    return count


def _export_cli(args):
    from desktop.api import ApiError, LocalClient

    parser = argparse.ArgumentParser(prog="python -m training.network export",
                                     description="Export retained network flows for independent annotation.")
    parser.add_argument("jobs", nargs="+", help="Completed job UUIDs")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(args)
    try:
        count = export(LocalClient(args.port), args.jobs, args.output)
    except (ApiError, ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
    print(f"Exported {count} retained flows without labels. Review coverage and annotate independently.")


def main():
    if sys.argv[1:2] == ["export"]:
        return _export_cli(sys.argv[2:])
    parser = argparse.ArgumentParser(
        description=__doc__, epilog="Export unlabeled flows: python -m training.network export --help"
    )
    parser.add_argument("path", type=Path)
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--source", required=True, help="Public provenance or an internal reference, no secrets")
    parser.add_argument("--license", dest="license_note", required=True, help="Verified use terms and attribution")
    parser.add_argument("--normal-label", required=True)
    parser.add_argument("--validate-only", action="store_true")
    try:
        print(_json(train(**vars(parser.parse_args()))).decode())
    except (ValueError, OSError, csv.Error, lgb.basic.LightGBMError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
