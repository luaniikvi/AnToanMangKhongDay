"""Derived identity features from frame addresses and SSID.

AWID 2 stores addresses as text, so the numeric column parser drops them and the
model never sees who is talking. These features restate the same facts as
floats so a CSV replay and a live capture produce identical values.
"""

import re

import numpy as np

ADDRESS_FIELDS = ("wlan.ra", "wlan.da", "wlan.ta", "wlan.sa", "wlan.bssid")
MULTICAST = 0x01
LOCALLY_ADMINISTERED = 0x02
# "?" is the AWID missing-value sentinel and must never compare equal to
# another "?", which would report a match that no frame ever carried.
_ADDRESS = re.compile(r"^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$|^[0-9a-f]{12}$")

# Which addresses each feature needs; absent ones yield NaN rather than zero so
# "field missing" stays distinguishable from "bit clear".
REQUIRED = {
    "d_ta_mcast": ("wlan.ta",),
    "d_ta_local": ("wlan.ta",),
    "d_ra_mcast": ("wlan.ra",),
    "d_ra_local": ("wlan.ra",),
    "d_da_mcast": ("wlan.da",),
    "d_sa_local": ("wlan.sa",),
    "d_ta_eq_bssid": ("wlan.ta", "wlan.bssid"),
    "d_sa_eq_ta": ("wlan.sa", "wlan.ta"),
}


def _octet0(value) -> float:
    """First address octet, or NaN when the field is absent or unparsable."""
    if value is None:
        return np.nan
    text = str(value).strip().lower()
    if not text:
        return np.nan
    head = text.split(":", 1)[0]
    try:
        return float(int(head, 16))
    except ValueError:
        return np.nan


def _norm(value) -> str:
    """Normalised address text, or "" when the field is absent or not an address."""
    text = "" if value is None else str(value).strip().lower()
    return text if _ADDRESS.match(text) else ""


def _is_series(value) -> bool:
    return hasattr(value, "map") and hasattr(value, "index")


def derive(fields: dict) -> dict:
    """Compute every derived feature from one frame's address fields.

    Values may be scalars (one live frame) or pandas Series (a CSV chunk); the
    same expressions run either way so replay and capture cannot drift.
    """
    if any(_is_series(value) for value in fields.values()):
        return _derive_series(fields)
    octet = {name: _octet0(fields.get(name)) for name in ADDRESS_FIELDS}
    out = {}
    for name in ("d_ta_mcast", "d_ta_local", "d_ra_mcast", "d_ra_local", "d_da_mcast", "d_sa_local"):
        source = REQUIRED[name][0]
        value = octet[source]
        if np.isnan(value):
            out[name] = np.nan
        else:
            flag = MULTICAST if name.endswith("mcast") else LOCALLY_ADMINISTERED
            out[name] = float(bool(int(value) & flag))
    for name, pair in (("d_ta_eq_bssid", ("wlan.ta", "wlan.bssid")),
                       ("d_sa_eq_ta", ("wlan.sa", "wlan.ta"))):
        left, right = _norm(fields.get(pair[0])), _norm(fields.get(pair[1]))
        out[name] = np.nan if not left or not right else float(left == right)
    return out


def _derive_series(fields: dict) -> dict:
    import pandas as pd

    series = {}
    for name in ADDRESS_FIELDS:
        value = fields.get(name)
        series[name] = value if _is_series(value) else pd.Series([value])
    octets = {}
    for name, value in series.items():
        text = value.astype("string").str.strip().str.lower()
        head = text.str.split(":", n=1).str[0]
        valid = head.str.fullmatch(r"[0-9a-f]{2}").fillna(False)
        octets[name] = pd.Series(
            [int(token, 16) if ok else np.nan for token, ok in zip(head, valid)],
            index=value.index, dtype="float64",
        )
    out = {}
    for name in ("d_ta_mcast", "d_ta_local", "d_ra_mcast", "d_ra_local", "d_da_mcast", "d_sa_local"):
        source = REQUIRED[name][0]
        flag = MULTICAST if name.endswith("mcast") else LOCALLY_ADMINISTERED
        column = octets[source]
        out[name] = pd.Series(
            [np.nan if np.isnan(v) else float(bool(int(v) & flag)) for v in column],
            index=column.index, dtype="float64",
        )
    pattern = r"^(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}$|^[0-9a-f]{12}$"
    for name, pair in (("d_ta_eq_bssid", ("wlan.ta", "wlan.bssid")),
                       ("d_sa_eq_ta", ("wlan.sa", "wlan.ta"))):
        left = series[pair[0]].astype("string").str.strip().str.lower()
        right = series[pair[1]].astype("string").str.strip().str.lower()
        both = left.str.match(pattern).fillna(False) & right.str.match(pattern).fillna(False)
        out[name] = pd.Series(
            [float(a == b) if ok else np.nan for a, b, ok in zip(left, right, both)],
            index=left.index, dtype="float64",
        )
    return out


def derive_row(values: dict) -> list:
    """Ordered values for the derived names a schema names."""
    computed = derive(values)
    return [computed[name] for name in _schema_order()]


def _schema_order() -> tuple[str, ...]:
    from .feature_schema import derived_names

    return derived_names()
