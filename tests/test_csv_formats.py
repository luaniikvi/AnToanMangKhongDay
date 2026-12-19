"""Offline file import contract. All CSV and capture examples are local test fixtures."""

import csv
from dataclasses import replace
import math
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

from backend.app.core.analysis_errors import AnalysisError
from backend.app.core.analysis_types import AnalysisConfig
from backend.app.core.awid_mapping import feature_mapping, required_fields, schema_document
from backend.app.core.csv_analysis import iter_csv_chunks
from backend.app.core.inference import get_inference_engine
from backend.app.core.preprocessing import prepare_raw_awid
from tests.network_fixtures import radiotap
from backend.app.config import MODEL_FEATURE_COUNT


class CsvFormats(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = get_inference_engine()
        cls.schema = cls.engine.schema
        cls.names = list(cls.schema.names)
        cls.columns = schema_document()["columns"]
        work = Path(__file__).resolve().parents[1] / "work" / "file-audit"
        work.mkdir(parents=True, exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=work)
        cls.addClassCleanup(tmp.cleanup)
        cls.path = Path(tmp.name) / "input.CSV"

    @staticmethod
    def raw(size=84):
        values = ["?"] * 154
        for index, value in {7: str(size), 8: str(size), 13: "14", 14: "1", 46: "5.5", 60: "-45",
                             63: "0x08", 65: "0", 66: "8", 69: "False", 79: "02:11:22:33:44:55"}.items():
            values[index] = value
        return values

    def read(self, *rows, **config):
        if len(rows) == 1 and isinstance(rows[0], bytes):
            self.path.write_bytes(rows[0])
        else:
            with self.path.open("w", encoding="utf-8-sig", newline="") as f:
                csv.writer(f).writerows(rows)
        self.info = {}
        return iter_csv_chunks(self.path, self.schema, AnalysisConfig(**config), info=self.info)

    def reject(self, code, *rows, field=None):
        with self.assertRaises(AnalysisError) as caught:
            list(self.read(*rows))
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        if field:
            self.assertIn(field, str(caught.exception))

    def assert_same_inference(self, left, right):
        self.assertEqual(left.vectors, right.vectors)
        self.assertEqual([replace(p, timestamp="") for p in left.predictions],
                         [replace(p, timestamp="") for p in right.predictions])

    def test_awid_both_widths_with_and_without_header(self):
        self.assertEqual([i + 1 for i, n in enumerate(self.columns) if n == "wlan.qos.buf_state_indicated"], [150, 153])
        for labeled in (False, True):
            for header in (False, True):
                with self.subTest(labeled=labeled, header=header):
                    data = [self.raw(n) + (["Normal"] if labeled else []) for n in (84, 85, 86)]
                    if header:
                        data.insert(0, self.columns[:154 + int(labeled)])
                    chunks = list(self.read(*data, chunk_rows=1, csv_layout="features"))
                    self.assertEqual(len(chunks), 3)
                    self.assertEqual(self.info["layout"], "awid")
                    self.assertEqual(self.info["has_header"], header)
                    self.assertEqual(self.info["has_labels"], labeled)
                    self.assertEqual(len(self.info["sources"]), MODEL_FEATURE_COUNT)
                    for index, block in enumerate(chunks):
                        self.assertEqual(block.source_rows, (index + 1 + header,))
                        self.assertEqual(block.expected_labels, (0 if labeled else None,))
                        self.assertFalse(block.prepared)
                        self.assertEqual(block.frame.shape, (1, 154))
                        x = prepare_raw_awid(block.frame, self.schema).iloc[0]
                        self.assertEqual((x.feat_7, x.feat_63, x.feat_69), (84 + index, 8, 0))
        self.assertEqual(chunks[-1].bytes_processed, self.path.stat().st_size)

    def test_only_publisher_duplicate_in_exact_header(self):
        for a, b in ((7, 8), (149, 151), (153, 154)):
            header = self.columns.copy()
            header[a], header[b] = header[b], header[a]
            self.reject("csv_schema", header, self.raw() + ["normal"])
        wrong = self.columns.copy()
        wrong[152] += ".1"
        self.reject("csv_schema", wrong, self.raw() + ["normal"])

    def test_raw_repeated_measurements_use_the_shared_wireless_policy(self):
        # radiotap.present.* and RSSI are no longer model features, so a repeated
        # value there must not reach the vector at all; a repeated scalar field
        # that the model still reads must keep failing closed.
        raw = self.raw()
        raw[14], raw[60] = "0,1", "-60,-49,-55"
        block = next(self.read(self.columns[:-1], raw))
        x = prepare_raw_awid(block.frame, self.schema).iloc[0]
        self.assertNotIn("radiotap.present.tsft", self.schema.names)
        self.assertNotIn("radiotap.dbm_antsignal", self.schema.names)
        self.assertEqual(x.feat_63, 8)
        raw[65] = "0,0"
        self.reject("invalid_field", self.columns[:-1], raw, field="wlan.fc.type")

    def test_bounded_numeric_buffer_matches_the_raw_preprocessor_and_does_not_alias(self):
        full = ["?"] * 154
        for i in self.schema.column_indices:
            full[i] = "1"
        full[46], full[60], full[142] = "5.5", "-62", "0xFFFFFFFFFFFF"
        sparse = [""] * 154
        sparse[7] = "0x00"
        blocks = list(self.read(self.columns[:-1], full, self.raw(), ["?"] * 154, sparse, self.raw(100), chunk_rows=2))
        self.assertEqual([len(block.frame) for block in blocks], [2, 2, 1])
        for block in blocks:
            self.assertFalse(block.prepared)
            self.assertEqual(list(block.prepared_frame), self.names)
            reference = prepare_raw_awid(block.frame, self.schema)
            self.assertEqual(reference.to_numpy().tobytes(), block.prepared_frame.to_numpy().tobytes())
            self.assert_same_inference(self.engine.predict_raw(block.frame),
                                       self.engine.predict_features(block.prepared_frame))
        self.assertEqual(blocks[0].frame.iloc[0, 142], "0xFFFFFFFFFFFF")
        # A row of "?" carries no positional field, but the address columns in
        # self.raw() still yield identity features, so only positional columns
        # are expected to be NaN.
        positional = [n for n in self.names if not n.startswith("d_")]
        self.assertTrue(blocks[1].prepared_frame[positional].iloc[0].isna().all())
        self.assertEqual(blocks[1].prepared_frame.iloc[1].notna().sum(), 1)

    def test_awid_evidence_not_width_or_inference_threshold(self):
        self.reject("csv_evidence", self.raw())
        self.reject("csv_evidence", ["0"] * 154, ["0"] * 154)
        self.reject("csv_evidence", ["?"] * 154, self.raw())
        self.reject("csv_evidence", self.raw(), ["?"] * 154)
        wrong = self.raw()
        wrong[65] = "2"
        self.reject("csv_evidence", self.raw(), wrong)
        self.reject("unknown_label", self.raw() + ["NORMAL"], self.raw() + ["other"], field="dòng 2")
        self.reject("csv_width", self.raw(), self.raw()[:-1], field="dòng 2")
        self.reject("invalid_field", self.columns[:-1], self.raw(), ["?"] * 69 + ["maybe"] + ["?"] * 84,
                    field="wlan.fc.retry")

    def test_named_reordering_ignored_columns_and_label_independence(self):
        values = [[str((j - i) * 1.125) if j % 5 else "?" for j in range(MODEL_FEATURE_COUNT)] for i in range(3)]
        baseline = self.engine.predict_features(next(self.read(self.names, *values)).frame)
        for labels, expected in ((["Injection", "0", "flooding"], (3, 0, 1)), (["1", "1", "1"], (1, 1, 1))):
            header = ["note", "class", *reversed(self.names), "group"]
            data = [["a,b", label, *reversed(row), "ignored"] for label, row in zip(labels, values)]
            block = next(self.read(header, *data, csv_layout="awid"))
            self.assertTrue(block.prepared)
            self.assertEqual(block.expected_labels, expected)
            self.assertEqual(block.source_rows, (2, 3, 4))
            self.assertEqual(list(block.frame), self.names)
            self.assertEqual(self.info["ignored_columns"], ["note", "group"])
            self.assertEqual(self.info["column_count"], MODEL_FEATURE_COUNT + 3)
            prediction = self.engine.predict_features(block.frame)
            self.assert_same_inference(prediction, baseline)

    def test_prepared_missing_duplicate_headerless_and_conflicting(self):
        for names in (self.names + ["class"] * 2, self.names + [self.names[1]],
                      self.names + ["frame.len"], self.names + ["wlan.fixed.capabilities"],
                      self.names[:-1] + [self.names[1]]):
            self.reject("csv_schema", names)
        self.reject("csv_schema", self.names[2:], field=self.names[0])
        self.assertEqual(self.info["missing_features"], self.names[:2])
        for count in (MODEL_FEATURE_COUNT, MODEL_FEATURE_COUNT + 1):
            self.reject("csv_evidence", ["0"] * count, ["1"] * count)
        self.reject("unknown_label", self.names + ["class"], ["?"] * MODEL_FEATURE_COUNT + ["N/A"], field="class")

    def test_low_information_is_not_normal_and_zero_is_observed(self):
        zero = ["0", *(["?"] * (MODEL_FEATURE_COUNT - 1))]
        row = [""] * MODEL_FEATURE_COUNT
        row[self.names.index("feat_69")] = "True"
        block = next(self.read(self.names, zero, ["?"] * MODEL_FEATURE_COUNT, row, ["0x2a"] + ["?"] * (MODEL_FEATURE_COUNT - 1)))
        result = self.engine.predict_features(block.frame)
        self.assertEqual([p.available_features for p in result.predictions], [1, 0, 1, 1])
        self.assertEqual(result.predictions[1].status, "insufficient_data")
        self.assertIsNone(result.predictions[1].class_id)
        self.assertEqual(block.frame.iloc[0, 0], 0)
        self.assertEqual(block.frame.iloc[3, 0], 42)
        self.assertTrue(block.frame.iloc[1].isna().all())
        self.assertTrue(math.isfinite(next(self.read(self.names, ["3.40282347e38"] + ["?"] * (MODEL_FEATURE_COUNT - 1))).frame.iloc[0, 0]))

    def test_wireless_source_is_not_inferred_from_generic_lengths(self):
        self.reject("csv_evidence", ["frame.len", "wlan.fc.type"], ["64", ""])
        self.reject("csv_evidence", ["wlan.fc.retry", "frame.cap_len", "ip.src"], ["?", "60", "192.0.2.2"])
        block = next(self.read(["frame.len", "wlan.fc.type", "frame.protocols"],
                               ["64", "", "wlan"], ["?", "?", "wlan"], ["?", "0", "wlan"]))
        self.assertEqual(block.frame.notna().sum(axis=1).tolist(), [1, 0, 1])

    def test_tshark_partial_mapping_multiple_and_conversion(self):
        # radiotap.present.tsft, RSSI and the TPC fields are no longer model
        # features, so the fixture only carries fields the schema still reads.
        header = ["frame.number", "frame.time_epoch", "wlan.fc.type_subtype",
                  "wlan.fixed.capabilities.ess", "wlan.ta", "wlan.bssid", "extra"]
        block = next(self.read(header, ["101", "173.25", "0x08", "True",
                                       "02:11:22:33:44:55", "02:11:22:33:44:55", "ignored"]))
        self.assertEqual(self.info["layout"], "tshark")
        # Derived features have no source column, so they are counted separately.
        derived = [n for n in self.names if n.startswith("d_")]
        self.assertEqual(len(self.info["sources"]) + len(self.info["missing_features"]) + len(derived),
                         MODEL_FEATURE_COUNT)
        self.assertEqual(self.info["ignored_columns"], ["extra"])
        self.assertEqual(self.info["sources"]["feat_89"], "wlan.fixed.capabilities.ess")
        self.assertEqual(block.frames[0]["frame.number"], "101")
        self.assertEqual(block.source_rows, (2,))
        self.assertEqual(block.source_timestamps, ("173.25",))
        x = block.frame.iloc[0]
        self.assertEqual((x.feat_63, x.feat_89, x.d_ta_eq_bssid), (8, 1, 1))
        self.assertTrue(math.isnan(x.feat_7))

    def test_impossible_lengths_after_a_known_good_record(self):
        wrong = self.raw()
        wrong[8] = "100"
        self.reject("invalid_field", self.columns[:-1], self.raw(), wrong, field="frame.cap_len")
        self.reject("invalid_field", ["wlan.fc.type", "frame.len", "frame.cap_len"], ["0", "20", "21"],
                    field="frame.cap_len")

    def test_technical_errors_do_not_become_missing(self):
        # Only fields the model still reads can raise: RSSI, channel frequency and
        # the CCMP IV are no longer model features.
        for field, value in (("wlan.fc.retry", "3"), ("wlan.fc.type", "4"), ("wlan.fc.subtype", "16"),
                             ("wlan.fc.retry", "1,0"),
                             ("wlan.fc.ds", "-1"), ("radiotap.datarate", "NaN"),
                             ("wlan.fc.frag", "2"), ("wlan.fc.protected", "5")):
            with self.subTest(field=field):
                self.reject("invalid_field", [field], [value], field=field)
        self.reject("csv_schema", ["wlan.fc.retry", "wlan.fc.retry"], [0, 1])
        self.reject("invalid_field", ["wlan.fc.type", "frame.protocols"], ["?", "eth:ip:tcp"])
        # TPC fields left the schema, so a contradictory pair no longer resolves
        # to an ambiguity error; the subtype alone must still parse.
        block = next(self.read(["wlan.tpcrep.reserved", "wlan.tpcrep.link_mrg", "wlan.fc.type_subtype"],
                               ["1", "1", "8"]))
        self.assertEqual(block.frame.iloc[0].feat_63, 8)
        self.reject("csv_evidence", ["frame.len", "ip.src"], ["30", "192.0.2.1"])
        self.reject("csv_evidence", ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"],
                    field="PCAP/PCAPNG")

    def test_malformed_rows_and_byte_limits(self):
        for raw, code in ((b"", "empty_input"), (b"\xff\xfe", "invalid_csv"), (b"PK\x03\x04", "invalid_csv"),
                          (b"\0\1", "invalid_csv"), (b'"a,b\n', "invalid_csv"), (b"\n", "empty_record")):
            self.reject(code, raw)
        self.reject("empty_input", self.names)
        for value in ("4 GB", "nan", "infinity", "1_2", "0xno", "1e50", "False"):
            self.reject("invalid_field", self.names, ["0"] * MODEL_FEATURE_COUNT, [value] + ["0"] * (MODEL_FEATURE_COUNT - 1), field="dòng 3, cột feat_7")
        with self.assertRaisesRegex(AnalysisError, "giới hạn"):
            list(self.read(self.names, ["0"] * MODEL_FEATURE_COUNT, max_csv_bytes=1))
        with self.assertRaisesRegex(AnalysisError, "giới hạn"):
            list(self.read(self.names, ["0"] * MODEL_FEATURE_COUNT, ["1"] * MODEL_FEATURE_COUNT, max_rows=1))

    def test_preview_boundary_does_not_consume_a_late_error(self):
        for invalid, code in ((b"\xff\n", "invalid_csv"), (b"1,2\n", "csv_width"), (b"\n", "empty_record")):
            data = (",".join(self.names) + "\n" + (",".join(["1"] * MODEL_FEATURE_COUNT) + "\n") * 128).encode()
            stream = self.read(data + invalid, chunk_rows=128)
            block = next(stream)
            self.assertEqual(block.bytes_processed, len(data))
            self.assertEqual(block.source_rows, tuple(range(2, 130)))
            with self.assertRaises(AnalysisError) as caught:
                next(stream)
            self.assertEqual(caught.exception.code, code)
            self.assertIn("dòng 130", str(caught.exception))

    def test_cancellation_and_new_file(self):
        cancel = threading.Event()
        self.path.write_bytes((",".join(self.names) + "\n" + (",".join(["1"] * MODEL_FEATURE_COUNT) + "\n") * 3).encode())
        stream = iter_csv_chunks(self.path, self.schema, AnalysisConfig(chunk_rows=1), cancel)
        self.assertEqual(next(stream).source_rows, (2,))
        cancel.set()
        with self.assertRaises(AnalysisError) as caught:
            next(stream)
        self.assertEqual(caught.exception.code, "cancelled")
        self.assertEqual(next(self.read(self.names, ["?"] * MODEL_FEATURE_COUNT)).source_rows, (2,))

    def test_streaming_above_32_mib_with_a_small_chunk_budget(self):
        # Generate one repeated, ignored application column on disk. No
        # persistent dataset or 32 MiB Python string is needed for this test.
        record = (",".join(["0"] + ["?"] * (MODEL_FEATURE_COUNT - 1) + ["x" * 65536]) + "\n").encode()
        with self.path.open("wb") as output:
            output.write((",".join(self.names + ["note"]) + "\n").encode())
            for _ in range(512):
                output.write(record)
        self.assertGreater(self.path.stat().st_size, 32 * 1024 * 1024)
        config = AnalysisConfig(chunk_bytes=512 * 1024)
        total = processed = 0
        for block in iter_csv_chunks(self.path, self.schema, config):
            self.assertLessEqual(block.bytes_processed - processed, config.chunk_bytes)
            total += len(block.frame)
            processed = block.bytes_processed
        self.assertEqual((total, processed), (512, self.path.stat().st_size))

    @unittest.skipUnless(shutil.which("tshark"), "TShark unavailable")
    def test_tshark_technical_csv_matches_original_capture(self):
        from backend.app.core.file_analysis import FileAnalyzer

        pcap = self.path.with_suffix(".pcap")
        pcap.write_bytes(radiotap())
        names = list(required_fields(feature_mapping(self.schema)))
        args = ["tshark", "-n", "-r", str(pcap), "-T", "fields", "-E", "header=y", "-E", "separator=,",
                "-E", "quote=d", "-E", "occurrence=a"]
        for field in names:
            args.extend(["-e", field])
        content = subprocess.check_output(args, timeout=30)
        block = next(self.read(content))
        actual = self.engine.predict_features(block.frame)
        expected = list(FileAnalyzer().run(pcap).iter_chunks())[0].inference
        self.assertEqual(self.info["missing_features"], [])
        self.assert_same_inference(expected, actual)
        self.assertEqual(len(actual.predictions), 1)
