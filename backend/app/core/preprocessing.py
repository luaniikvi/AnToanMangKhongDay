"""Validate inputs before reusing the original AWID preprocessing functions."""

import warnings

import numpy as np
import pandas as pd

from file_manager import parse_float32

from ..config import AWID_WIDTHS

ADDRESS_POSITIONS = {"wlan.ra": 75, "wlan.da": 76, "wlan.ta": 77, "wlan.sa": 78, "wlan.bssid": 79}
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


def _validated_float32(series: pd.Series, name: str) -> pd.Series:
    if pd.api.types.is_complex_dtype(series.dtype):
        raise InputValidationError(f"{name}: complex numbers are not AWID numeric fields")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", RuntimeWarning)
            parsed = parse_float32(_normalise_missing(series))
    except (ValueError, TypeError, OverflowError) as exc:
        raise InputValidationError(f"{name}: cannot convert values to float32") from exc
    if parsed is None:
        raise InputValidationError(
            f"{name}: malformed numeric/hex value; refusing whole-column NaN substitution"
        )
    values = parsed.to_numpy(dtype=np.float32, na_value=np.nan)
    if np.isinf(values).any():
        raise InputValidationError(f"{name}: infinity or float32 overflow is not supported")
    return parsed


def prepare_raw_awid(frame: pd.DataFrame, schema: FeatureSchema) -> pd.DataFrame:
    """154 positional features, or 154 plus a label that is never a predictor.

    A schema that also carries derived features arrives already assembled: the
    caller computed those columns and named them alongside the positional ones,
    so only the positional part is projected here.
    """
    require_frame(frame)
    positional = [(name, index) for name, index in zip(schema.names, schema.column_indices) if index >= 0]
    derived = [name for name, index in zip(schema.names, schema.column_indices) if index < 0]
    if derived and set(derived) <= set(frame.columns):
        columns = [frame.iloc[:, index] if index >= 0 else frame[name].reset_index(drop=True)
                   for name, index in zip(schema.names, schema.column_indices)]
        return _convert_columns(pd.concat(columns, axis=1).set_axis(schema.names, axis="columns"), schema)
    if frame.shape[1] not in AWID_WIDTHS:
        raise InputValidationError(f"AWID input needs 154 or 155 columns; received {frame.shape[1]}")
    if not derived:
        return _convert_columns(frame.iloc[:, [index for _, index in positional]], schema)
    # A raw 154-column AWID record still carries the address columns, so the
    # derived features are computed here rather than demanded from the caller.
    from .derived import derive

    inputs = {name: frame.iloc[:, position].reset_index(drop=True)
              for name, position in ADDRESS_POSITIONS.items() if position < frame.shape[1]}
    computed = [derive(inputs)[name] for name in derived]
    base = frame.iloc[:, [index for _, index in positional]].reset_index(drop=True)
    extra = pd.DataFrame({name: values for name, values in zip(derived, computed)})
    return _convert_columns(pd.concat([base, extra], axis=1).set_axis(schema.names, axis="columns"), schema)


def prepare_named_features(frame: pd.DataFrame, schema: FeatureSchema) -> pd.DataFrame:
    """Validate named input and restore the exact model column order."""
    require_frame(frame)
    if frame.columns.has_duplicates:
        raise InputValidationError("Prepared feature columns must be unique")
    if tuple(frame.columns) == schema.names:
        return _convert_columns(frame, schema)
    indices = frame.columns.get_indexer(schema.names)
    if (indices < 0).any() or len(frame.columns) != len(schema.names):
        missing = [name for name in schema.names if name not in frame.columns]
        extra = [name for name in frame.columns if name not in schema.names]
        raise InputValidationError(f"Feature mismatch: missing={missing[:5]}, unexpected={extra[:5]}")
    return _convert_columns(frame.iloc[:, indices], schema)


def _convert_columns(frame: pd.DataFrame, schema: FeatureSchema) -> pd.DataFrame:
    """Convert only model columns, excluding unrelated fields and any label."""
    if all(dtype == np.float32 for dtype in frame.dtypes) and not np.isinf(frame.to_numpy(copy=False)).any():
        return frame if tuple(frame.columns) == schema.names else frame.set_axis(schema.names, axis="columns")
    converted = {
        name: _validated_float32(series, name)
        for name, (_, series) in zip(schema.names, frame.items(), strict=True)
    }
    return pd.DataFrame(converted, index=frame.index, dtype=np.float32)
