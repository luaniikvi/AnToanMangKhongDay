"""Validate artifact indices; semantic mappings come from the publisher schema."""

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Sequence

from ..config import AWID_FIELD_COUNT, AWID_WIDTHS, MODEL_FEATURE_COUNT
from .errors import ArtifactError


@dataclass(frozen=True, slots=True)
class FeatureSchema:
    names: tuple[str, ...]
    column_indices: tuple[int, ...]
    checksum: str = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        content = json.dumps(self.names, separators=(",", ":")).encode("utf-8")
        object.__setattr__(self, "checksum", hashlib.sha256(content).hexdigest())

    @classmethod
    def from_artifact(cls, feature_names: Sequence[str]) -> "FeatureSchema":
        if isinstance(feature_names, (str, bytes)):
            raise ArtifactError("Feature artifact must be a sequence of column names")
        try:
            names = tuple(feature_names)
        except TypeError as exc:
            raise ArtifactError("Feature artifact must be a sequence of column names") from exc
        if len(names) != MODEL_FEATURE_COUNT:
            raise ArtifactError(f"The supplied model requires {MODEL_FEATURE_COUNT} feature names")
        indices = []
        for name in names:
            if not isinstance(name, str) or not re.fullmatch(r"feat_(0|[1-9]\d*)", name):
                raise ArtifactError(f"Invalid positional AWID feature name: {name!r}")
            index = int(name.split("_", 1)[1])
            if not 0 <= index < AWID_FIELD_COUNT:
                raise ArtifactError(f"Feature index cannot reference the label or an absent field: {name}")
            indices.append(index)
        if len(set(names)) != len(names):
            raise ArtifactError("The supplied model requires unique feature names")
        return cls(names, tuple(indices))

    def as_dict(self) -> dict:
        from .awid_mapping import feature_mapping, mapping_checksum

        feature_mapping(self)
        return {
            "count": len(self.names),
            "names": list(self.names),
            "awid_column_indices_zero_based": list(self.column_indices),
            "raw_column_counts": list(AWID_WIDTHS),
            "checksum": self.checksum,
            "semantic_mapping_status": "publisher_schema_mapped",
            "semantic_mapping_checksum": mapping_checksum(),
            "semantic_mapping_note": "75 AWID 2 definitions mapped; TShark version/types checked per analyzer. Independent paired PCAP/CSV parity is still pending.",
        }
