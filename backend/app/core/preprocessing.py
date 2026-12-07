"""Validate inputs before reusing the original AWID preprocessing functions."""

import warnings

import numpy as np
import pandas as pd

from file_manager import _parse_series_to_float32, preprocess_for_inference

from .errors import InputValidationError
from .feature_schema import FeatureSchema


def require_frame(frame: pd.DataFrame) -> None:
    if not isinstance(frame, pd.DataFrame):
        raise InputValidationError("Input must be a pandas DataFrame")
    if frame.empty:
        raise InputValidationError("Input contains no records")


def _normalise_missing(series: pd.Series) -> pd.Series:
    if pd.api.types.is_object_dtype(series.dtype) or pd.api.types.is_string_dtype(series.dtype):
        # '?' and an empty CSV field are missing values in the legacy CSV reader.
        missing = series.map(lambda value: isinstance(value, str) and value.strip() in {"?", ""})
        return series.mask(missing, np.nan)
    return series


def _check_numeric(series: pd.Series, name: str) -> None:
    if pd.api.types.is_complex_dtype(series.dtype):
        raise InputValidationError(f"{name}: complex numbers are not AWID numeric fields")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            parsed, ok = _parse_series_to_float32(series)
    except (ValueError, TypeError, OverflowError) as exc:
        raise InputValidationError(f"{name}: cannot convert values to float32") from exc
    if not ok or parsed is None:
        raise InputValidationError(f"{name}: malformed numeric/hex value; refusing whole-column NaN substitution")
    values = parsed.to_numpy(dtype=np.float32, na_value=np.nan)
    if np.isinf(values).any():
        raise InputValidationError(f"{name}: infinity or float32 overflow is not supported")


def prepare_raw_awid(frame: pd.DataFrame, schema: FeatureSchema) -> pd.DataFrame:
    """154 positional features, or 154 plus a label that is never a predictor."""
    require_frame(frame)
    if frame.shape[1] not in (154, 155):
        raise InputValidationError(f"AWID input needs 154 or 155 columns; received {frame.shape[1]}")
    normalised = frame.copy(deep=True)
    for name, index in zip(schema.names, schema.column_indices):
        series = _normalise_missing(frame.iloc[:, index])
        _check_numeric(series, name)
        normalised.isetitem(index, series)
    # Keep the established conversion, order and NaN semantics for valid input.
    result = preprocess_for_inference(normalised, list(schema.names))
    return result.astype(np.float32)


def prepare_named_features(frame: pd.DataFrame, schema: FeatureSchema) -> pd.DataFrame:
    """For a later verified extractor; this function itself does not parse PCAP."""
    require_frame(frame)
    if frame.columns.has_duplicates:
        raise InputValidationError("Prepared feature columns must be unique")
    missing = [name for name in schema.names if name not in frame.columns]
    extra = [name for name in frame.columns if name not in schema.names]
    if missing or extra:
        raise InputValidationError(f"Feature mismatch: missing={missing[:5]}, unexpected={extra[:5]}")
    converted = {}
    for name in schema.names:
        series = _normalise_missing(frame[name])
        _check_numeric(series, name)
        # Reuse the same scalar conversion as the legacy raw-data path.
        parsed, _ = _parse_series_to_float32(series)
        converted[name] = parsed
    return pd.DataFrame(converted, index=frame.index, dtype=np.float32)
