"""Validate artifact indices; semantic mappings come from the publisher schema."""

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Sequence

from .errors import ArtifactError


@dataclass(frozen=True, slots=True)
class FeatureSchema:
    names: tuple[str, ...]
    column_indices: tuple[int, ...]

    @classmethod
    def from_artifact(cls, feature_names: Sequence[str]) -> "FeatureSchema":
        if isinstance(feature_names, (str, bytes)):
            raise ArtifactError("Feature artifact must be a sequence of column names")
        try:
            names = tuple(feature_names)
        except TypeError as exc:
            raise ArtifactError("Feature artifact must be a sequence of column names") from exc
        if len(names) != 75:
            raise ArtifactError("The supplied model requires 75 feature names")
        indices = []
        for name in names:
            if not isinstance(name, str) or not re.fullmatch(r"feat_(0|[1-9]\d*)", name):
                raise ArtifactError(f"Invalid positional AWID feature name: {name!r}")
            index = int(name.split("_", 1)[1])
            if not 0 <= index < 154:
                raise ArtifactError(f"Feature index cannot reference the label or an absent field: {name}")
            indices.append(index)
        if len(set(names)) != len(names):
            raise ArtifactError("The supplied model requires unique feature names")
        return cls(names, tuple(indices))

    @property
    def checksum(self) -> str:
        content = json.dumps(self.names, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(content).hexdigest()

    def as_dict(self) -> dict:
        from .awid_mapping import feature_mapping, mapping_checksum
        feature_mapping(self)
        return {
            "count": len(self.names),
            "names": list(self.names),
            "awid_column_indices_zero_based": list(self.column_indices),
            "raw_column_counts": [154, 155],
            "checksum": self.checksum,
            "semantic_mapping_status": "publisher_schema_mapped",
            "semantic_mapping_checksum": mapping_checksum(),
            "semantic_mapping_note": "75 AWID 2 definitions mapped; TShark version/types checked per analyzer. Independent paired PCAP/CSV parity is still pending.",
        }
