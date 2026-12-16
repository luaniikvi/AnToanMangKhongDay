import math
import unittest

from backend.app.core.awid_mapping import (
    AnalysisError,
    extract_values,
    scalar_value,
    schema_document,
)


class RadiotapPresenceTests(unittest.TestCase):
    def test_repeated_flags(self):
        mapping = tuple(
            entry
            for entry in schema_document()["features"]
            if entry["tshark_field"].startswith("radiotap.present.")
        )
        self.assertTrue(mapping)
        for raw, expected in [("1,0", 1), ("0,1", 1), ("False,False", 0), ("True,1,0", 1), ("0", 0)]:
            fields = {entry["tshark_field"]: raw for entry in mapping}
            self.assertEqual(extract_values(fields, mapping), [expected] * len(mapping))

    def test_missing_and_invalid(self):
        def parse(raw):
            return scalar_value(raw, field="radiotap.present.tsft", field_type="FT_BOOLEAN")

        self.assertTrue(math.isnan(parse("")))
        for raw in ("1,", "1,2", "0,,1", "1,0\t"):
            with self.assertRaises(AnalysisError):
                parse(raw)

    def test_antenna_signal(self):
        def parse(raw):
            return scalar_value(raw, field="radiotap.dbm_antsignal", field_type="FT_INT8")

        for raw in ("-55", "-55,-55", "-70,-55", "-55,-70,-80"):
            self.assertEqual(parse(raw), -55)
        self.assertTrue(math.isnan(parse("")))
        for raw in ("-55,", "-129,-55", "-55,128", "-55,nan", "-55,1.5", "-55,0\t"):
            with self.assertRaises(AnalysisError):
                parse(raw)

    def test_other_repetitions_remain_ambiguous(self):
        for field, kind in [("radiotap.channel.freq", "FT_UINT32"), ("wlan.fc.retry", "FT_BOOLEAN")]:
            with self.assertRaises(AnalysisError):
                scalar_value("1,0", field=field, field_type=kind)

    def test_tshark_namespace_reset(self):
        import shutil
        import struct
        import subprocess

        if not shutil.which("tshark"):
            self.skipTest("TShark unavailable")
        # Two signal measurements in separate Radiotap namespaces.
        header = struct.pack("<HHII4xQbbB", 0, 27, 0xA0000021, 0x820, 123, -72, -55, 0)
        packet = header + bytes.fromhex("d4000000020000000001")
        data = (
            struct.pack("<IHHIIIIIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127, 0, 0, len(packet), len(packet))
            + packet
        )
        mapping = tuple(schema_document()["features"])
        names = list(
            dict.fromkeys(
                entry[key] for entry in mapping for key in ("tshark_field", "alternate_field") if key in entry
            )
        )
        args = ["tshark", "-n", "-r", "-", "-T", "fields", "-E", "occurrence=a"]
        for name in names:
            args.extend(["-e", name])
        output = subprocess.check_output(args, input=data, timeout=15)
        fields = dict(zip(names, output.decode().rstrip("\r\n").split("\t"), strict=True))
        self.assertIn(fields["radiotap.present.tsft"], ("True,False", "1,0"))
        self.assertEqual(fields["radiotap.dbm_antsignal"], "-72,-55")
        values = extract_values(fields, mapping)
        parsed = dict(zip((entry["tshark_field"] for entry in mapping), values, strict=True))
        self.assertEqual(parsed["radiotap.present.tsft"], 1)
        self.assertEqual(parsed["radiotap.present.antenna"], 1)
        self.assertEqual(parsed["radiotap.dbm_antsignal"], -55)


class AwidPreprocessingTests(unittest.TestCase):
    def test_named_and_raw_vectors_are_identical_across_batches(self):
        import numpy as np
        import pandas as pd

        from backend.app.core.inference import get_inference_engine

        engine = get_inference_engine()
        schema = engine.schema
        raw = pd.DataFrame(np.ones((engine.config.batch_size + 1, 154), dtype=np.float32))
        raw.iloc[1] = np.nan
        raw.iloc[-1, schema.column_indices[0]] = 15
        named = raw.iloc[:, list(schema.column_indices)].set_axis(schema.names, axis=1)
        self.assertEqual(engine.predict_one(raw.iloc[0]).predicted_samples, 1)
        prepared = engine.predict_features(named.iloc[:, ::-1])
        # Text input also exercises hex conversion, missing values and label exclusion.
        fields = raw.astype(object).fillna("?")
        fields.iloc[-1, schema.column_indices[0]] = "0x0F"
        result = engine.predict_raw(fields.assign(label="normal"))
        self.assertEqual(result.vectors, prepared.vectors)
        self.assertEqual(result.predicted_samples, len(raw) - 1)
        self.assertEqual(result.predictions[1].status, "insufficient_data")
        self.assertEqual(
            [p.class_probabilities for p in result.predictions],
            [p.class_probabilities for p in prepared.predictions],
        )

    def test_api_rejects_invalid_values_and_duplicate_names(self):
        import numpy as np
        import pandas as pd

        from backend.app.core.errors import InputValidationError
        from backend.app.core.inference import get_inference_engine
        from backend.app.core.preprocessing import prepare_named_features

        schema = get_inference_engine().schema
        valid = pd.DataFrame(np.ones((1, len(schema.names)), dtype=np.float32), columns=schema.names)
        for value in (np.float32(np.inf), "broken", "0xGG", 1e70, 1j):
            frame = valid.copy()
            frame[schema.names[0]] = value
            with self.subTest(value=value), self.assertRaises(InputValidationError):
                prepare_named_features(frame, schema)
        with self.assertRaises(InputValidationError):
            prepare_named_features(valid.set_axis([schema.names[0]] * len(schema.names), axis=1), schema)

    def test_sparse_and_malformed_columns_across_chunks(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        import numpy as np

        import file_manager as files

        with TemporaryDirectory() as folder:
            train, test = Path(folder, "train.csv"), Path(folder, "test.csv")
            train.write_text("?,1,1,1,normal\n?,2,2,2,flooding\n0x7,3,3,3,injection\n0x8,4,4,4,unknown\n")
            test.write_text("?,1,1,1,normal\n?,2,2,2,injection\n?,3,text,3,flooding\n")
            with (
                patch.multiple(
                    files,
                    TRAIN_FILE=train,
                    TEST_FILE=test,
                    MODEL_DIR=folder,
                    CACHE_FILE=Path(folder, "cache.joblib"),
                ),
                redirect_stdout(io.StringIO()),
                redirect_stderr(io.StringIO()),
            ):
                first = files.load_and_preprocess_data(chunksize=2)
                cached = files.load_and_preprocess_data(chunksize=1)
            for a, b in zip(first[:4], cached[:4], strict=True):
                self.assertTrue(a.equals(b))
            features, labels, heldout, truth, _ = first
            self.assertEqual(list(features), ["feat_0", "feat_1"])
            self.assertEqual(list(heldout), list(features))
            self.assertTrue(heldout.feat_0.isna().all())
            self.assertEqual(features.feat_0.dropna().tolist(), [7.0])
            self.assertTrue(all(dtype == np.float32 for dtype in features.dtypes))
            self.assertEqual(sorted(labels), [0, 1, 3])
            self.assertEqual(list(truth), [0, 3, 1])

    def test_cli_streams_one_header_and_keeps_previous_output_on_failure(self):
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from unittest.mock import Mock, patch

        import numpy as np

        from training.pipeline import run_predict

        model = Mock()
        scores = np.array([[0.8, 0.1, 0.05, 0.05]])
        model.predict_proba.return_value = scores
        with (
            TemporaryDirectory() as folder,
            patch("training.pipeline.load_model_for_inference", return_value=(model, ["feat_0"], {})),
            redirect_stdout(io.StringIO()),
            redirect_stderr(io.StringIO()),
        ):
            source, target = Path(folder, "in.csv"), Path(folder, "out.csv")
            source.write_text("1\n2\n3\n")
            run_predict(source, target, chunksize=1)
            self.assertEqual(
                target.read_text().splitlines(), ["predicted_label,confidence", *(["normal,0.8"] * 3)]
            )
            before = target.read_bytes()
            model.predict_proba.side_effect = [scores, ValueError("invalid batch")]
            with self.assertRaisesRegex(ValueError, "invalid batch"):
                run_predict(source, target, chunksize=1)
            self.assertEqual(target.read_bytes(), before)
            self.assertEqual(set(Path(folder).iterdir()), {source, target})

    def test_batch_explanations_reuse_predictions_and_match_single_row(self):
        from unittest.mock import patch

        import numpy as np
        import pandas as pd

        from backend.app.core.explanations import explain_predictions
        from backend.app.core.inference import get_inference_engine

        engine = get_inference_engine()
        width = len(engine.schema.names)
        frame = pd.DataFrame(
            np.arange(3 * width, dtype=np.float32).reshape(3, width), columns=engine.schema.names
        )
        batch = engine.predict_features(frame)
        with patch.object(engine._model, "predict_proba", side_effect=AssertionError("duplicate prediction")):
            summary = explain_predictions(engine, batch, [2])[0]
        winner = batch.predictions[2]
        vector = batch.vectors[-width * 4 :]
        details = engine.explain(vector, winner.class_probabilities)["classes"][winner.predicted_label]
        self.assertEqual(summary["prediction_score"], winner.prediction_score)
        self.assertAlmostEqual(summary["raw_margin"], details["raw"], places=7)
        self.assertAlmostEqual(summary["base_value"], details["base"], places=7)
