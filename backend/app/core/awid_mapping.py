"""Evidence-backed mapping of the released AWID 2 schema, not AWID3.

The artifact supplies positions/order. The archived publisher table supplies
semantics. Wireshark's old dissector supplies the retired capability masks.
No feature is inferred from a feat_N name alone or from unrelated IP flows.
"""

from functools import lru_cache
import hashlib
import json
import math
from pathlib import Path
import re

from ..config import AWID_FIELD_COUNT
from .analysis_errors import AnalysisError
from .feature_schema import FeatureSchema


SCHEMA_PATH = Path(__file__).with_name("data") / "awid2_schema.json"


@lru_cache(maxsize=1)
def schema_document() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def mapping_checksum() -> str:
    return hashlib.sha256(SCHEMA_PATH.read_bytes()).hexdigest()


ADDRESS_FIELDS = ("wlan.ra", "wlan.da", "wlan.ta", "wlan.sa", "wlan.bssid")


def feature_mapping(schema: FeatureSchema) -> tuple[dict, ...]:
    document = schema_document()
    if len(document["columns"]) != AWID_FIELD_COUNT + 1 or document["columns"][-1] != "class":
        raise AnalysisError("schema_error", "The bundled AWID publisher schema is invalid")
    definitions = {entry["feature"]: entry for entry in document["features"]}
    derived = {entry["feature"]: entry for entry in document.get("derived", ())}
    result = []
    for name, index in zip(schema.names, schema.column_indices):
        if name.startswith("d_"):
            entry = derived.get(name)
            if entry is None:
                raise AnalysisError("schema_error", f"No verified derived definition for {name}")
            if index != -1:
                raise AnalysisError("schema_error", f"Derived feature {name} must not carry an AWID column index")
            result.append({
                "feature": name,
                "awid_index": -1,
                "awid_field": name,
                "tshark_field": name,
                "tshark_type": "FT_FLOAT",
                "conversion": "derived",
                "sources": entry["sources"],
                "meaning": entry["meaning"],
            })
            continue
        entry = definitions.get(name)
        if entry is None or entry["awid_index"] != index or entry["awid_field"] != document["columns"][index]:
            raise AnalysisError("schema_error", f"No verified AWID definition for {name}")
        result.append(dict(entry))
    return tuple(result)


def required_fields(mapping: tuple[dict, ...]) -> dict[str, str]:
    required = {
        entry["tshark_field"]: entry["tshark_type"]
        for entry in mapping
        if entry["conversion"] != "derived"
    }
    for entry in mapping:
        if "alternate_field" in entry:
            required[entry["alternate_field"]] = entry["alternate_type"]
        for source in entry.get("sources", ()):
            # Addresses are text in AWID; tshark reports them as strings.
            required.setdefault(source, "FT_ETHER")
    return required


def scalar_value(text: str, *, field: str, field_type: str) -> float:
    """TShark -T fields scalars; an empty observed field is genuinely absent.

    Radiotap can reset its namespace within a header. A presence flag
    describes whether the field occurs anywhere in that header.
    For repeated antenna RSSI use the strongest measured signal per frame.
    Other repeated measurements remain ambiguous.
    """
    if text == "":
        return math.nan
    if "," in text and field_type == "FT_BOOLEAN" and field.startswith("radiotap.present."):
        flags = text.split(",")
        if not all(flag in {"0", "1", "False", "True"} for flag in flags):
            raise AnalysisError("invalid_field", f"Invalid repeated boolean for {field}")
        return float(any(flag in {"1", "True"} for flag in flags))
    if "," in text and field == "radiotap.dbm_antsignal" and field_type == "FT_INT8":
        # Keep one observed dBm value, independent of antenna order.
        signals = text.split(",")
        if any(not re.fullmatch(r"-?[0-9]{1,3}", signal) for signal in signals):
            raise AnalysisError("invalid_field", f"Invalid repeated signal for {field}")
        return max(scalar_value(signal, field=field, field_type=field_type) for signal in signals)
    if "," in text or "\t" in text or "\n" in text:
        raise AnalysisError("ambiguous_field", f"Repeated/ambiguous {field}: scalar AWID mapping unavailable")
    if field_type == "FT_BOOLEAN":
        if text in ("True", "1"):
            return 1.0
        if text in ("False", "0"):
            return 0.0
        raise AnalysisError("invalid_field", f"Invalid boolean for {field}")
    if field_type == "FT_STRING":
        # These two AWID fields are *numeric* 48-bit IV strings, not free text.
        if field not in {"wlan.tkip.extiv", "wlan.ccmp.extiv"} or not re.fullmatch(r"0x[0-9A-Fa-f]{12}", text):
            raise AnalysisError("invalid_field", f"Unverified string encoding for {field}")
    try:
        value = float(int(text, 16)) if re.fullmatch(r"0[xX][0-9A-Fa-f]+", text) else float(text)
    except (ValueError, OverflowError) as exc:
        raise AnalysisError("invalid_field", f"Non-numeric TShark value for {field}") from exc
    if not math.isfinite(value):
        raise AnalysisError("invalid_field", f"Non-finite TShark value for {field}")
    integer_type = re.fullmatch(r"FT_(U?INT)(\d+)", field_type)
    if integer_type:
        bits = int(integer_type[2])
        signed = integer_type[1] == "INT"
        lower, upper = (-(2 ** (bits - 1)), 2 ** (bits - 1) - 1) if signed else (0, 2 ** bits - 1)
        if not value.is_integer() or not lower <= value <= upper:
            raise AnalysisError("invalid_field", f"Out-of-range integer for {field} ({field_type})")
    return value


def extract_values(fields: dict[str, str], mapping: tuple[dict, ...]) -> list[float]:
    parsed = {}
    result = []
    derived_inputs = {name: fields.get(name) for name in ADDRESS_FIELDS}
    for entry in mapping:
        if entry["conversion"] == "derived":
            from .derived import derive

            result.append(derive(derived_inputs)[entry["feature"]])
            continue
        field = entry["tshark_field"]
        if field not in fields:
            raise AnalysisError("missing_field", f"Extractor omitted required column {field}")
        if field not in parsed:
            parsed[field] = scalar_value(fields[field], field=field, field_type=entry["tshark_type"])
        value = parsed[field]
        if entry["conversion"] == "legacy_tpc_margin":
            alternate = entry["alternate_field"]
            if alternate not in fields:
                raise AnalysisError("missing_field", f"Extractor omitted required column {alternate}")
            reserved = scalar_value(fields[alternate], field=alternate, field_type=entry["alternate_type"])
            if not math.isnan(reserved):
                subtype = scalar_value(fields.get("wlan.fc.type_subtype", ""), field="wlan.fc.type_subtype", field_type="FT_UINT16")
                if subtype not in {5, 8} or not math.isnan(value):
                    raise AnalysisError("ambiguous_field", "Cannot reconstruct the historical TPC Link Margin byte unambiguously")
                # AWID's old dissector emitted this byte as signed Link Margin
                # even in Beacon/Probe Response; modern TShark calls it Reserved.
                value = reserved
        if entry["conversion"] == "capability_bits" and not math.isnan(value):
            if not value.is_integer() or not 0 <= value <= 65535:
                raise AnalysisError("invalid_field", "Invalid 16-bit capability word")
            word = int(value)
            if entry["ap_only"]:
                # Old dissector emitted CFP AP only when ESS bit was set.
                value = float((word & entry["mask"]) >> entry["shift"]) if word & 1 else math.nan
            else:
                value = float(bool(word & entry["mask"]))
        result.append(value)
    return result
