"""Shape/value fixtures test software contracts, not attack-detection efficacy."""

from pathlib import Path
import sys

import numpy as np
import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


@pytest.fixture
def schema():
    from backend.app.core.inference import InferenceEngine
    return InferenceEngine().schema


@pytest.fixture
def raw_fixture():
    # Deliberately constructed numeric values exercise shape/coercion/parity.
    # They do not represent traffic or trustworthy Normal/attack labels.
    return pd.DataFrame(np.tile(np.arange(154, dtype=np.float32) % 2, (5, 1)))
