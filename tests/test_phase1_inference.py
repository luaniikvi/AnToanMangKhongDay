"""Phase 1 contract tests. No fake live traffic, security alerts or accuracy claims."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
from unittest.mock import Mock, patch

import numpy as np
import pandas as pd
import pytest

from backend.app.config import InferenceConfig
from backend.app.core import inference as module
from backend.app.core.errors import ArtifactError, InputValidationError, PredictionError
from backend.app.core.feature_schema import FeatureSchema
from backend.app.core.inference import InferenceEngine, artifact_checksums, get_inference_engine
from backend.app.core.preprocessing import prepare_named_features, prepare_raw_awid
from file_manager import preprocess_for_inference

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_HASHES = {
    "wifi_ids_lgbm.pkl": "96eb45bf75cc0287e69ba37a05108c14be3758db09db103bbf6ff2313aa398e9",
    "model_features.pkl": "44a771155486d03b314082fa6b1dd703a464693ae6a59d52c0eb65aebc49bf88",
}


def make_estimator_double(schema, classes=(2, 0, 3, 1), scores=(0.1, 0.2, 0.1, 0.6)):
    """Only a unit-test double for column order/lifecycle, never production data."""
    return SimpleNamespace(
        classes_=np.asarray(classes),
        n_features_in_=75,
        booster_=SimpleNamespace(feature_name=lambda: list(schema.names)),
        set_params=Mock(),
        predict_proba=Mock(side_effect=lambda frame, **kwargs: np.tile(scores, (len(frame), 1))),
    )


def test_protected_artifact_hashes():
    assert artifact_checksums() == EXPECTED_HASHES


def test_model_load_and_information():
    engine = InferenceEngine().load()
    info = engine.model_info()
    assert info["schema"]["count"] == 75
    assert info["runtime_cpu_threads"] == 2
    assert {entry["class_id"] for entry in info["classes"]} == {0, 1, 2, 3}
    assert info["recorded_training_metadata"]["total_iterations"] == 250
    assert info["schema"]["semantic_mapping_status"] == "publisher_schema_mapped"
    assert not info["pcap_extraction_verified"]
    assert not info["live_capture_verified"]
    assert artifact_checksums() == EXPECTED_HASHES


def test_preprocessing_matches_legacy(raw_fixture, schema):
    frame = raw_fixture.astype(object)
    frame.iloc[0, schema.column_indices[0]] = "0x10"
    frame.iloc[1, schema.column_indices[1]] = np.nan
    expected = preprocess_for_inference(frame, list(schema.names))
    actual = prepare_raw_awid(frame, schema)
    pd.testing.assert_frame_equal(actual, expected)
    assert all(dtype == np.float32 for dtype in actual.dtypes)


def test_missing_marker_matches_csv_reader(raw_fixture, schema):
    frame = raw_fixture.astype(object)
    frame.iloc[0, schema.column_indices[0]] = "?"
    prepared = prepare_raw_awid(frame, schema)
    assert np.isnan(prepared.iloc[0, 0])
    assert prepared.iloc[1:, 0].notna().all()


def test_label_is_never_a_feature(raw_fixture, schema):
    frame = raw_fixture.copy()
    frame[154] = ["not-a-label", "normal", "injection", "flooding", "impersonation"]
    pd.testing.assert_frame_equal(prepare_raw_awid(frame, schema), prepare_raw_awid(raw_fixture, schema))


def test_named_features_reordered_by_artifact(raw_fixture, schema):
    expected = prepare_raw_awid(raw_fixture, schema)
    reversed_frame = expected.loc[:, list(reversed(schema.names))]
    pd.testing.assert_frame_equal(prepare_named_features(reversed_frame, schema), expected)


@pytest.mark.parametrize("width", [0, 74, 75, 153, 156])
def test_invalid_raw_width(width, schema):
    with pytest.raises(InputValidationError):
        prepare_raw_awid(pd.DataFrame(np.zeros((1, width))), schema)


@pytest.mark.parametrize("bad", ["not-a-number", "Infinity", "-inf", 1e100, 1 + 2j])
def test_invalid_values_rejected_not_zero_filled(raw_fixture, schema, bad):
    frame = raw_fixture.astype(object)
    frame.iloc[0, schema.column_indices[0]] = bad
    with pytest.raises(InputValidationError):
        prepare_raw_awid(frame, schema)


def test_wrong_named_columns_rejected(raw_fixture, schema):
    frame = prepare_raw_awid(raw_fixture, schema)
    with pytest.raises(InputValidationError, match="missing"):
        prepare_named_features(frame.drop(columns=[schema.names[0]]), schema)
    with pytest.raises(InputValidationError, match="unique"):
        prepare_named_features(pd.concat([frame, frame.iloc[:, :1]], axis=1), schema)


def test_schema_rejects_label_index_and_duplicates():
    good = [f"feat_{index}" for index in range(75)]
    for last in ["feat_154", "feat_-1", "arbitrary", "feat_0"]:
        with pytest.raises(ArtifactError):
            FeatureSchema.from_artifact(good[:-1] + [last])


def test_one_row_and_batch_and_json(raw_fixture):
    engine = InferenceEngine(InferenceConfig(batch_size=2))
    result = engine.predict_raw(raw_fixture)
    single = engine.predict_one(raw_fixture.iloc[0].tolist())
    assert result.total_samples == result.predicted_samples == 5
    assert single.predictions[0].class_id == result.predictions[0].class_id
    assert single.predictions[0].prediction_score == pytest.approx(result.predictions[0].prediction_score)
    assert [record.row_index for record in result.predictions] == list(range(5))
    assert result.inference_time_ms >= 0
    assert result.processing_time_ms >= result.inference_time_ms
    assert result.timestamp.endswith("+00:00")
    json.dumps(result.to_dict(), allow_nan=False)


def test_class_column_mapping_uses_model_classes(raw_fixture, schema):
    double = make_estimator_double(schema)
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        result = InferenceEngine(InferenceConfig(batch_size=2)).predict_raw(raw_fixture)
    assert all(record.class_id == 1 and record.predicted_label == "flooding" for record in result.predictions)
    assert result.predictions[0].class_probabilities["normal"] == pytest.approx(0.2)
    assert double.predict_proba.call_count == 3
    assert max(len(call.args[0]) for call in double.predict_proba.call_args_list) <= 2


def test_load_once_even_concurrently(schema):
    double = make_estimator_double(schema)
    count = 0
    lock = threading.Lock()

    def loader():
        nonlocal count
        with lock:
            count += 1
        time.sleep(0.02)
        return double, schema.names, {}

    with patch.object(module, "load_model_for_inference", side_effect=loader):
        engine = InferenceEngine()
        with ThreadPoolExecutor(max_workers=4) as pool:
            assert all(value is engine for value in pool.map(lambda _: engine.load(), range(8)))
        engine.model_info()
    assert count == 1


def test_factory_shares_single_instance():
    with patch.object(module, "_shared_engine", None):
        with ThreadPoolExecutor(max_workers=4) as pool:
            engines = list(pool.map(lambda _: get_inference_engine(), range(8)))
        assert all(engine is engines[0] for engine in engines)


def test_all_missing_has_no_fabricated_prediction(raw_fixture, schema):
    double = make_estimator_double(schema)
    frame = raw_fixture.copy()
    frame.iloc[:, list(schema.column_indices)] = np.nan
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        result = InferenceEngine().predict_raw(frame)
    assert result.predicted_samples == 0
    assert all(record.status == "insufficient_data" for record in result.predictions)
    assert all(record.class_id is None and record.prediction_score is None and record.class_probabilities is None for record in result.predictions)
    double.predict_proba.assert_not_called()
    json.dumps(result.to_dict(), allow_nan=False)


def test_low_confidence_is_separate_from_class(raw_fixture, schema):
    double = make_estimator_double(schema, scores=(0.25, 0.25, 0.25, 0.25))
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        result = InferenceEngine().predict_raw(raw_fixture)
    assert all(record.status == "low_confidence" for record in result.predictions)
    assert all(record.prediction_score == 0.25 for record in result.predictions)


def test_mixed_insufficient_rows_keep_alignment(raw_fixture, schema):
    double = make_estimator_double(schema)
    frame = raw_fixture.copy()
    frame.iloc[1, list(schema.column_indices)] = np.nan
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        result = InferenceEngine().predict_raw(frame)
    assert result.predicted_samples == 4
    assert result.predictions[1].status == "insufficient_data"
    assert result.predictions[1].predicted_label is None
    assert all(result.predictions[i].predicted_label == "flooding" for i in [0, 2, 3, 4])
    assert len(double.predict_proba.call_args.args[0]) == 4


def test_wrong_probability_width_is_rejected(raw_fixture, schema):
    double = make_estimator_double(schema)
    double.predict_proba.side_effect = lambda frame, **kwargs: np.zeros((len(frame), 3))
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        with pytest.raises(PredictionError, match="dimensions"):
            InferenceEngine().predict_raw(raw_fixture)


@pytest.mark.parametrize("mismatch", ["classes", "feature_order", "feature_count"])
def test_model_schema_mismatch_is_rejected(schema, mismatch):
    double = make_estimator_double(schema)
    if mismatch == "classes":
        double.classes_ = np.asarray([0, 1, 2, 9])
    elif mismatch == "feature_order":
        double.booster_.feature_name = lambda: list(reversed(schema.names))
    else:
        double.n_features_in_ = 74
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        with pytest.raises(ArtifactError):
            InferenceEngine().load()


@pytest.mark.parametrize("scores", [(np.nan, 0, 0, 1), (-1, 1, 0, 1), (0.1, 0.1, 0.1, 0.1)])
def test_invalid_model_output_does_not_become_normal(raw_fixture, schema, scores):
    double = make_estimator_double(schema, scores=scores)
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        with pytest.raises(PredictionError):
            InferenceEngine().predict_raw(raw_fixture)


def test_missing_or_changed_artifact_is_explicit(schema):
    with patch.object(module, "load_model_for_inference", side_effect=FileNotFoundError("missing model")):
        with pytest.raises(ArtifactError, match="missing model"):
            InferenceEngine().load()
    double = make_estimator_double(schema)
    with patch.object(module, "load_model_for_inference", return_value=(double, schema.names, {})):
        with patch.object(module, "artifact_checksums", side_effect=[EXPECTED_HASHES, {"changed": "yes"}]):
            with pytest.raises(ArtifactError, match="changed"):
                InferenceEngine().load()


def test_limits_and_mode_are_validated(raw_fixture):
    with pytest.raises(InputValidationError, match="limit"):
        InferenceEngine(InferenceConfig(max_response_rows=1)).predict_raw(raw_fixture)
    with pytest.raises(InputValidationError, match="mode"):
        InferenceEngine().predict_raw(raw_fixture, mode="simulation")
    with pytest.raises(InputValidationError):
        InferenceEngine().predict_one(None)


@pytest.mark.parametrize("config", [{"cpu_threads": 0}, {"cpu_threads": 10}, {"batch_size": 0}, {"batch_size": 100_000}, {"confidence_threshold": float("nan")}, {"confidence_threshold": "0.5"}, {"confidence_threshold": None}, {"minimum_present_features": 0}])
def test_bad_config_rejected(config):
    with pytest.raises(ValueError):
        InferenceConfig(**config)


def test_modes_preserved_without_claiming_a_capture(raw_fixture):
    engine = InferenceEngine()
    for mode in ["offline", "replay", "live"]:
        assert engine.predict_raw(raw_fixture, mode=mode).mode == mode
    assert not engine.model_info()["live_capture_verified"]


def test_legacy_cli_parity_on_contract_fixture(raw_fixture, tmp_path):
    # Constructed contract input, NOT independent traffic or attack evidence.
    source = tmp_path / "contract_fixture.csv"
    destination = tmp_path / "legacy_result.csv"
    raw_fixture.to_csv(source, index=False, header=False)
    before = artifact_checksums()
    result = subprocess.run(
        [sys.executable, "-B", str(ROOT / "main.py"), "--predict", str(source), "--output", str(destination)],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=120,
        env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    legacy = pd.read_csv(destination)
    current = InferenceEngine().predict_raw(raw_fixture)
    assert legacy.predicted_label.tolist() == [record.predicted_label for record in current.predictions]
    np.testing.assert_allclose(legacy.confidence.to_numpy(), [record.prediction_score for record in current.predictions], rtol=1e-10, atol=1e-12)
    assert artifact_checksums() == before == EXPECTED_HASHES


@pytest.mark.skipif(not os.environ.get("WIFI_SENTINEL_TEST_CSV"), reason="No user-provided real AWID CSV; fixture parity is not independent evaluation")
def test_user_provided_csv_parity():
    source = Path(os.environ["WIFI_SENTINEL_TEST_CSV"])
    frame = pd.read_csv(source, header=None, na_values="?", low_memory=False, nrows=4096)
    model, names, _ = module.load_model_for_inference()
    features = preprocess_for_inference(frame, names)
    usable = features.notna().any(axis=1)
    expected = model.predict_proba(features.loc[usable])
    actual = InferenceEngine().predict_raw(frame)
    records = [record for record in actual.predictions if record.status != "insufficient_data"]
    np.testing.assert_allclose(expected.max(axis=1), [record.prediction_score for record in records])
    assert [int(model.classes_[index]) for index in expected.argmax(axis=1)] == [record.class_id for record in records]
