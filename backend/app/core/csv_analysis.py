"""Strict streaming AWID CSV: never pad, truncate or skip malformed records."""

import csv
from pathlib import Path
import threading
from typing import Iterator

import pandas as pd

from file_manager import ID_TO_LABEL

from .analysis_errors import AnalysisError
from .analysis_types import AnalysisConfig, InputChunk, check_cancel
from .awid_mapping import feature_mapping, schema_document
from .feature_schema import FeatureSchema


def _label(value: str, row: int) -> int:
    mapping = {name.lower(): key for key, name in ID_TO_LABEL.items()}
    mapping.update({str(key): key for key in ID_TO_LABEL})
    try:
        return mapping[value.strip().lower()]
    except KeyError as exc:
        raise AnalysisError("unknown_label", f"CSV line {row}: class must be normal/flooding/impersonation/injection or ID 0–3") from exc


def iter_csv_chunks(path: Path, schema: FeatureSchema, config: AnalysisConfig,
                    cancel: threading.Event | None = None) -> Iterator[InputChunk]:
    feature_mapping(schema)  # Verify positional interpretation before inference.
    columns = schema_document()["columns"]
    width = None
    header = None
    rows, indices, labels = [], [], []
    pending_bytes = processed_bytes = count = 0

    def chunk():
        frame = pd.DataFrame(rows, columns=header if config.csv_layout == "features" else None)
        return InputChunk(frame, tuple(indices), (None,) * len(rows), tuple(labels),
                          processed_bytes, config.csv_layout == "features")

    with path.open("rb") as source:
        line_number = 0
        while True:
            check_cancel(cancel)
            raw = source.readline(config.max_line_bytes + 1)
            if not raw:
                break
            line_number += 1
            if len(raw) > config.max_line_bytes or b"\x00" in raw:
                raise AnalysisError("csv_line_limit", f"CSV line {line_number}: overlong or contains NUL bytes")
            if processed_bytes + len(raw) > config.max_csv_bytes:
                raise AnalysisError("input_limit", "CSV grew beyond the configured byte limit")
            try:
                text = raw.decode("utf-8-sig" if line_number == 1 else "utf-8")
                values = next(csv.reader([text], strict=True))
            except (UnicodeError, csv.Error, StopIteration) as exc:
                raise AnalysisError("invalid_csv", f"CSV line {line_number}: invalid UTF-8/CSV or multiline field") from exc
            if not values:
                raise AnalysisError("empty_record", f"CSV line {line_number}: empty records are not silently skipped")
            if width is None:
                width = len(values)
                if config.csv_layout == "features":
                    has_label = width == len(schema.names) + 1 and values[-1] == "class"
                    candidate = values[:-1] if has_label else values
                    if len(candidate) != 75 or len(set(candidate)) != 75 or set(candidate) != set(schema.names):
                        raise AnalysisError("csv_schema", "Prepared CSV needs the exact 75 feat_N headers and optional final class")
                    header = candidate
                    processed_bytes += len(raw)
                    continue
                if width not in (154, 155):
                    raise AnalysisError("csv_schema", f"AWID 2 CSV requires 154/155 columns; got {width}")
                if values == columns[:width]:
                    processed_bytes += len(raw)
                    continue
            if len(values) != width:
                raise AnalysisError("csv_width", f"CSV line {line_number}: got {len(values)} columns, expected {width}")
            if count >= config.max_rows:
                raise AnalysisError("row_limit", f"CSV exceeds {config.max_rows} records")
            # Flush *before* adding a record that exceeds the chunk byte budget.
            if rows and (len(rows) >= config.chunk_rows or pending_bytes + len(raw) > config.chunk_bytes):
                yield chunk()
                rows, indices, labels = [], [], []
                pending_bytes = 0
            if len(raw) > config.chunk_bytes:
                raise AnalysisError("chunk_limit", f"CSV line {line_number} exceeds the chunk byte limit")
            labeled = width == (76 if config.csv_layout == "features" else 155)
            labels.append(_label(values[-1], line_number) if labeled else None)
            rows.append(values[:-1] if labeled else values)
            indices.append(line_number)
            processed_bytes += len(raw)
            pending_bytes += len(raw)
            count += 1
        if rows:
            yield chunk()
    if count == 0:
        raise AnalysisError("empty_input", "CSV contains a header but no data records")
