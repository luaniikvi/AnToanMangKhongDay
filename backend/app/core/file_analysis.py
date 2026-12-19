"""Stream offline file analysis results to the job manager or CSV exporter."""

import hashlib
import threading
import time
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path

from file_manager import ID_TO_LABEL

from .analysis_errors import AnalysisError, UNSUPPORTED_FILE
from .analysis_types import AnalysisChunk, AnalysisConfig, check_cancel, input_path
from .awid_mapping import mapping_checksum
from .capture_file import inspect_capture
from .csv_analysis import iter_csv_chunks
from .errors import InputValidationError
from .evaluation import per_class
from .explanations import MAX_EXPLAINED_ROWS, explain_predictions
from .explanations import VERSION as EXPLANATION_VERSION
from .identity_rules import VERSION as IDENTITY_RULES_VERSION, IdentityRules
from .inference import InferenceEngine, get_inference_engine
from .pcap_analysis import iter_pcap_chunks, mapping_for
from .multilayer import CaptureSession
from .tshark import TShark

EXPLAIN_SCORE = 0.80


def _fingerprint(path: Path):
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns, stat.st_ino


def _input_hash(path: Path, cancel, expected_bytes: int):
    digest = hashlib.sha256()
    consumed = 0
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            check_cancel(cancel)
            consumed += len(block)
            if consumed > expected_bytes:
                raise AnalysisError("input_changed", "Input grew while hashing; analysis stopped")
            digest.update(block)
    if consumed != expected_bytes:
        raise AnalysisError("input_changed", "Input size changed while hashing; analysis stopped")
    return digest.hexdigest()


def inspect_offline_capture(path, kind, config, cancel):
    """Enforce file-analysis extensions independently of the Live/Replay readers."""
    info = inspect_capture(path, config, cancel)
    if info.format != kind:
        raise AnalysisError("capture_extension",
                            f"Chữ ký {info.format.upper()} không khớp đuôi .{kind}. Hãy mở bản gốc đúng định dạng.")
    return info


class LabelMetrics:
    """Fixed 4x4 state, no retained per-record results or inferred ground truth."""

    def __init__(self):
        self.matrix = [[0] * 4 for _ in range(4)]
        self.labeled = self.evaluated = 0

    def add(self, expected, prediction):
        if expected is None:
            return
        self.labeled += 1
        if prediction.class_id is not None:
            self.matrix[expected][prediction.class_id] += 1
            self.evaluated += 1

    def to_dict(self):
        if not self.labeled:
            return None
        classes = per_class(self.matrix)
        for row in classes:
            row.update(false_positive=row["predicted"] - row["true_positive"],
                       false_negative=row["support"] - row["true_positive"])
        correct = sum(self.matrix[key][key] for key in range(4))
        return {
            "correct": correct,
            "incorrect": self.evaluated - correct,
            "false_positive": sum(self.matrix[0][1:]),
            "false_negative": sum(row[0] for row in self.matrix[1:]),
            "weighted_f1": (
                sum(c["support"] * c["f1"] for c in classes) / self.evaluated if self.evaluated else None
            ),
            "class_order": [ID_TO_LABEL[key] for key in range(4)],
            "confusion_matrix_true_rows_predicted_columns": deepcopy(self.matrix),
            "labeled_rows": self.labeled,
            "evaluated_rows": self.evaluated,
            "excluded_insufficient_rows": self.labeled - self.evaluated,
            "evaluation_coverage": self.evaluated / self.labeled,
            "accuracy": correct / self.evaluated if self.evaluated else None,
            "macro_f1": sum(row["f1"] for row in classes) / 4 if self.evaluated else None,
            "per_class": classes,
            "undefined_precision_recall_f1_value": 0.0,
            "includes_low_confidence_predictions": True,
            "independence": "not established; labels come from this input file only",
        }


class FileAnalyzer:
    def __init__(
        self,
        engine: InferenceEngine | None = None,
        config: AnalysisConfig | None = None,
        tshark_path: str | Path | None = None,
        *,
        tool: TShark | None = None,
    ):
        self.engine = engine or get_inference_engine()
        self.config = config or AnalysisConfig()
        self.tshark_path = tshark_path
        self._tool = tool

    @property
    def tool(self):
        if self._tool is None:
            self._tool = TShark(self.tshark_path, self.config)
        return self._tool

    def run(self, path: str | Path, *, kind: str | None = None, cancel: threading.Event | None = None,
            session: CaptureSession | None = None):
        suffix = Path(path).suffix.lower()
        selected = kind or {".csv": "csv", ".pcap": "pcap", ".pcapng": "pcapng"}.get(suffix)
        if selected not in {"csv", "pcap", "pcapng"}:
            raise AnalysisError("file_type", UNSUPPORTED_FILE)
        return AnalysisRun(self, input_path(path, selected, self.config), selected, cancel, session)


class AnalysisRun:
    """One consumer per run; close its iterator on cancellation/early stop.

    Earlier chunks are provisional. A late input/tool error marks the run failed;
    callers must not present an incomplete file as a successful analysis.
    """

    def __init__(self, analyzer: FileAnalyzer, path: Path, kind: str, cancel, session=None):
        self.session = (session or CaptureSession()) if kind != "csv" else None
        self.analyzer, self.path, self.kind, self.cancel = analyzer, path, kind, cancel
        self.expected_sha256 = None
        self._used = False
        self._metrics = LabelMetrics()
        self._samples = []
        self._explain_done = False
        # Passive address-relationship checks run in parallel with the model on
        # the same projected frames; they never feed predictions.
        self._identity = IdentityRules() if kind != "csv" else None
        self._summary = {
            "status": "pending",
            "mode": "offline",
            "input_kind": kind,
            "source": str(path),
            "source_bytes": path.stat().st_size,
            "source_sha256": None,
            "samples": 0,
            "predicted_samples": 0,
            "insufficient_samples": 0,
            "low_confidence_samples": 0,
            # Factual observation counts, not a calibrated quality score or a
            # new minimum-feature rule. Many AWID fields are frame-specific.
            "input_information": {
                "single_value_samples": 0,
                "minimum_observed_values": None,
                "maximum_observed_values": None,
            },
            "class_counts": {name: 0 for name in ID_TO_LABEL.values()},
            "inference_time_ms": 0.0,
            "elapsed_seconds": 0.0,
            "metrics": None,
            "independent_evaluation_performed": False,
            "live_capture_performed": False,
            "score_semantics": "Uncalibrated classifier score, not probability of compromise",
            "compatibility": {
                "status": "pending",
                "schema": "AWID 2 / AWID-CLS-R",
                "semantic_mapping_checksum": mapping_checksum(),
                "independent_pcap_csv_parity": "pending: no paired independent capture/AWID CSV supplied",
                "warnings": [
                    "AWID 2 was collected in a WEP testbed. This model has no established WPA2/WPA3/home-network efficacy."
                ],
            },
        }

    @property
    def summary(self):
        return deepcopy(self._summary)

    def rule_hits(self):
        """source_row -> findings for rows this run's identity rules flagged.

        Exposed separately from the classifier output so a consumer can tell a
        rule assertion from a model prediction instead of conflating them.
        """
        if self._identity is None:
            return {}
        hits = {}
        for finding in self._identity.snapshot()["findings"]:
            hits.setdefault(finding["source_row"], []).append(finding)
        return hits

    def _explain_samples(self, block, inference):
        """Explain a few real anomalous packets instead of asserting a result.

        Only rows the shipped model already labelled as an attack with an
        uncalibrated score >= EXPLAIN_SCORE are kept, at most MAX_EXPLAINED_ROWS per
        run, so the extra TreeSHAP cost stays bounded and the explanation always
        refers to a packet that actually travelled through the pipeline.
        """
        if self._explain_done or len(self._samples) >= MAX_EXPLAINED_ROWS:
            return
        # Rank within each class, preserving input order when scores tie.
        groups = {1: [], 2: [], 3: []}
        for position, prediction in enumerate(inference.predictions):
            if (
                prediction.class_id in groups
                and prediction.status == "predicted"
                and prediction.prediction_score is not None
                and prediction.prediction_score >= EXPLAIN_SCORE
            ):
                groups[prediction.class_id].append(position)
        room = MAX_EXPLAINED_ROWS - len(self._samples)
        quota = max(1, room // len(groups))
        wanted = []
        for positions in groups.values():
            positions.sort(key=lambda i: inference.predictions[i].prediction_score, reverse=True)
            wanted.extend(positions[:quota])
        wanted = sorted(wanted[:room])
        if not wanted:
            return
        try:
            rows = explain_predictions(self.analyzer.engine, inference, wanted)
        except Exception as exc:  # an explanation must never fail the analysis
            self._explain_done = True
            self._summary["explanation_status"] = {"status": "unavailable", "reason": str(exc)[:200]}
            return
        for position, row in zip(wanted, rows, strict=True):
            self._samples.append(
                {
                    "source_row": block.source_rows[position],
                    "source_timestamp": block.source_timestamps[position],
                    **row,
                }
            )
        self._summary["explanation_status"] = {
            "status": "available",
            "method": "exact_tree_shap",
            "version": EXPLANATION_VERSION,
            "units": "log-odds margin (not probability)",
            "explained_rows": len(self._samples),
            "candidate_rows_not_explained": sum(map(len, groups.values())) - len(wanted),
        }
        if len(self._samples) >= MAX_EXPLAINED_ROWS:
            self._explain_done = True

    def inspect(self):
        """Capture structure + tool/schema checks; CSV validation completes while reading."""
        check_cancel(self.cancel)
        schema = self.analyzer.engine.schema
        if self.kind == "csv":
            return {
                "status": "requires_full_csv_validation",
                "layout": "auto",
                "note": "Width/header/numeric/label checks run on every record. Positional files must come from AWID 2, not arbitrary flow CSVs.",
            }
        info = inspect_offline_capture(self.path, self.kind, self.analyzer.config, self.cancel)
        evidence = self.analyzer.tool.probe(mapping_for(info, schema, self.session.mode), self.cancel)
        return {"status": "structure_and_tool_verified", "capture": info.to_dict(), "tshark": evidence}

    def iter_chunks(self):
        if self._used:
            raise AnalysisError(
                "run_consumed", "Create a new analysis run instead of reusing a consumed iterator"
            )
        self._used = True
        started = time.perf_counter()
        self._summary["status"] = "running"
        iterator = None
        try:
            original = _fingerprint(self.path)
            check_cancel(self.cancel)
            self._summary["source_sha256"] = _input_hash(self.path, self.cancel, original[0])
            if self.expected_sha256 and self._summary["source_sha256"] != self.expected_sha256:
                raise AnalysisError("input_changed", "Tệp đã thay đổi sau khi kiểm tra. Hãy chọn lại tệp.")
            compatibility = self.inspect()
            self._summary["compatibility"].update(compatibility)
            schema = self.analyzer.engine.schema
            self._summary["feature_schema_checksum"] = schema.checksum
            if self.kind == "csv":
                csv_info = {}
                iterator = iter_csv_chunks(self.path, schema, self.analyzer.config, self.cancel, info=csv_info)
                total_packets = None
            else:
                capture = compatibility["capture"]
                # No second scan is necessary: this exact immutable inspection is reused.
                from .capture_file import CaptureInfo

                info = CaptureInfo(**capture)
                total_packets = info.packets
                iterator = iter_pcap_chunks(
                    self.path, schema, self.analyzer.config, self.analyzer.tool, info, self.cancel,
                    session=self.session,
                )
                if 105 in info.link_types:
                    self._summary["compatibility"]["warnings"].append(
                        "Raw 802.11 lacks Radiotap; genuinely unavailable radio fields remain NaN."
                    )
            for block in iterator:
                check_cancel(self.cancel)
                if self.session:
                    self._summary.update(self.session.snapshot())
                    if not block.source_rows:
                        done = self._summary["samples"]
                        yield AnalysisChunk(None, (), (), (), dict(status="running", mode="offline",
                            processed_samples=done, total_samples=total_packets, fraction=done/total_packets,
                            processed_bytes=block.bytes_processed, source_bytes=original[0]))
                        continue
                try:
                    inference = (
                        self.analyzer.engine.predict_features(block.prepared_frame, mode="offline")
                        if block.prepared_frame is not None
                        else self.analyzer.engine.predict_raw(block.frame, mode="offline")
                    )
                except InputValidationError as exc:
                    raise AnalysisError(
                        "incompatible_values",
                        f"Source rows/frames {block.source_rows[0]}–{block.source_rows[-1]}: {exc}",
                    ) from exc
                summary = self._summary
                summary["model_checksum"] = inference.model_checksum
                if not self.session:
                    summary["samples"] += inference.total_samples
                    summary["wireless_samples"] = summary["samples"]
                    summary["analysis_mode"] = "wireless"
                    summary["compatibility"].update(layout=csv_info["layout"], has_labels=csv_info["has_labels"],
                        has_header=csv_info["has_header"], mapped_count=len(csv_info["sources"]),
                        missing_features=csv_info["missing_features"], column_count=csv_info["column_count"])
                summary["predicted_samples"] += inference.predicted_samples
                summary["inference_time_ms"] += inference.inference_time_ms
                for prediction, expected in zip(inference.predictions, block.expected_labels):
                    information = summary["input_information"]
                    observed = prediction.available_features
                    information["single_value_samples"] += observed == 1
                    minimum = information["minimum_observed_values"]
                    maximum = information["maximum_observed_values"]
                    information["minimum_observed_values"] = (
                        observed if minimum is None else min(minimum, observed)
                    )
                    information["maximum_observed_values"] = (
                        observed if maximum is None else max(maximum, observed)
                    )
                    if prediction.class_id is None:
                        summary["insufficient_samples"] += 1
                    else:
                        summary["class_counts"][prediction.predicted_label] += 1
                    summary["low_confidence_samples"] += prediction.status == "low_confidence"
                    self._metrics.add(expected, prediction)
                self._explain_samples(block, inference)
                summary["metrics"] = self._metrics.to_dict()
                progress = {
                    "status": "running",
                    "mode": "offline",
                    "processed_samples": summary["samples"],
                    "total_samples": total_packets,
                    "source_bytes": summary["source_bytes"],
                    "processed_bytes": block.bytes_processed,
                    "byte_semantics": "CSV bytes consumed"
                    if self.kind == "csv"
                    else "captured frame bytes, excluding container headers",
                    "fraction": summary["samples"] / total_packets
                    if total_packets
                    else min(1.0, block.bytes_processed / summary["source_bytes"]),
                }
                if self._identity is not None and block.frames:
                    from .wireless import security

                    for frame, source_row in zip(block.frames, block.source_rows):
                        if frame:
                            frame = {**frame, "_security": security(frame)}
                            self._identity.feed(frame, source_row)
                    self._summary["identity_rules"] = self._identity.snapshot()
                yield AnalysisChunk(
                    inference,
                    block.source_rows,
                    block.source_timestamps,
                    block.expected_labels,
                    progress,
                    block.frames,
                    None if block.prepared else block.frame,
                )
            check_cancel(self.cancel)
            if _fingerprint(self.path) != original:
                raise AnalysisError(
                    "input_changed", "Input file changed during analysis; discard provisional results"
                )
            if self.session:
                self.session.flush(final=True)
                self._summary.update(self.session.snapshot())
                if not self.session.wireless:
                    self._summary["compatibility"].update(schema=None, warnings=[], awid="not_applied")
                    self._summary.pop("feature_schema_checksum", None)
            self._summary["status"] = "complete"
            self._summary["compatibility"]["status"] = "validated_input_contract"
            self._summary["explanations"] = self._samples
            if self._samples:
                self._summary.setdefault(
                    "explanation_status",
                    {"status": "available", "method": "exact_tree_shap", "explained_rows": len(self._samples)},
                )
            else:
                self._summary.setdefault(
                    "explanation_status",
                    {
                        "status": "no_candidate_rows",
                        "note": "No packet reached the explainable score/class threshold for this input.",
                    },
                )
        except GeneratorExit:
            self._summary.update(
                status="incomplete",
                error={"code": "consumer_closed", "message": "Result consumer stopped before completion"},
            )
            raise
        except KeyboardInterrupt:
            self._summary.update(
                status="cancelled", error={"code": "cancelled", "message": "User interrupted offline analysis"}
            )
            raise
        except Exception as exc:
            self._summary.update(
                status="cancelled" if getattr(exc, "code", None) == "cancelled" else "failed",
                error={"code": getattr(exc, "code", "analysis_failed"), "message": str(exc)},
            )
            self._summary["compatibility"]["status"] = "failed_or_incomplete"
            raise
        finally:
            if iterator is not None:
                iterator.close()
            self._summary["elapsed_seconds"] = time.perf_counter() - started
            self._summary["finished_at_utc"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
