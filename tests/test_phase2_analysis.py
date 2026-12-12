"""Contract/integration tests only; none establishes independent IDS efficacy.

All CSV values, labels and PCAP bytes constructed here are explicitly fixtures.
Real TShark + the actual supplied model verify the software path, not accuracy.
"""

from dataclasses import replace
import csv
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

import numpy as np
import pandas as pd
import psutil
import pytest

from backend.app.core.analysis_errors import AnalysisError, CaptureToolError
from backend.app.core.analysis_export import export_csv
from backend.app.core.analysis_types import AnalysisConfig, MIB
from backend.app.core.awid_mapping import extract_values, feature_mapping, mapping_checksum, required_fields, scalar_value, schema_document
from backend.app.core.capture_file import inspect_capture
from backend.app.core.csv_analysis import iter_csv_chunks
from backend.app.core.file_analysis import FileAnalyzer, LabelMetrics
from backend.app.core.inference import InferenceEngine, artifact_checksums, get_inference_engine
from backend.app.core.tshark import TShark, find_tshark, process_lines
from capture_fixtures import ng_block, pcap_bytes, pcapng_bytes, wifi_frames


@pytest.fixture(scope="module")
def engine():
    return get_inference_engine().load()


@pytest.fixture(scope="module")
def tool():
    try:
        result = TShark()
    except CaptureToolError as exc:
        pytest.skip(f"Actual TShark integration unavailable: {exc}")
    return result


def csv_fixture(path, rows=5, *, labeled=False, missing=False, header=None):
    # Deliberately numeric shape fixture. Labels are arbitrary contract labels.
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output, lineterminator="\n")
        if header is not None:
            writer.writerow(header)
        for number in range(rows):
            values = ["?"] * 154 if missing else [str(index % 2) for index in range(154)]
            if labeled:
                values.append(["normal", "flooding", "impersonation", "injection"][number % 4])
            writer.writerow(values)
    return path


def consume(run):
    # Retention here is bounded by tiny contract fixture size, not production.
    blocks = list(run.iter_chunks())
    assert run.summary["status"] == "complete"
    return blocks


def test_official_schema_and_all_75_artifact_positions(engine):
    document = schema_document()
    assert len(document["columns"]) == 155
    assert document["columns"][7:9] == ["frame.len", "frame.cap_len"]
    assert document["columns"][116] == "wlan_mgt.fixed.sequence"
    assert document["columns"][-2:] == ["data.len", "class"]
    assert "frame.number" not in document["columns"]
    mapping = feature_mapping(engine.schema)
    assert len(mapping) == 75
    assert tuple(entry["awid_index"] for entry in mapping) == engine.schema.column_indices
    assert len(mapping_checksum()) == 64
    assert len(document["source_evidence"]) == 6


@pytest.mark.parametrize("text,kind,expected", [("True", "FT_BOOLEAN", 1), ("False", "FT_BOOLEAN", 0),
    ("0x0008", "FT_UINT16", 8), ("-42", "FT_INT8", -42), ("1.0", "FT_FLOAT", 1),
    ("0x000000000010", "FT_STRING", 16)])
def test_tshark_scalar_representation(text, kind, expected):
    assert scalar_value(text, field="wlan.ccmp.extiv" if kind == "FT_STRING" else "contract.field", field_type=kind) == expected


@pytest.mark.parametrize("text,kind", [("1,1", "FT_UINT8"), ("NaN", "FT_FLOAT"), ("inf", "FT_FLOAT"),
    ("yes", "FT_BOOLEAN"), ("aa:bb", "FT_STRING"), ("123", "FT_STRING"),
    ("-1", "FT_UINT8"), ("256", "FT_UINT8"), ("1.5", "FT_UINT16"), ("128", "FT_INT8")])
def test_no_ambiguous_or_invented_scalar(text, kind):
    with pytest.raises(AnalysisError):
        scalar_value(text, field="wlan.ccmp.extiv", field_type=kind)


def test_missing_fields_vs_absent_columns_and_old_capability_masks(engine):
    mapping = feature_mapping(engine.schema)
    fields = dict.fromkeys(required_fields(mapping), "")
    values = extract_values(fields, mapping)
    assert all(math.isnan(value) for value in values)
    with pytest.raises(AnalysisError, match="omitted"):
        extract_values({}, mapping)
    fields["wlan.fixed.capabilities"] = "0xffff"
    by_name = dict(zip(engine.schema.names, extract_values(fields, mapping)))
    assert by_name["feat_91"] == (0x020c >> 2)
    assert all(by_name[f"feat_{index}"] == 1 for index in [94, 95, 100, 101, 102])
    fields["wlan.fixed.capabilities"] = "0xfffe"  # STA: CFP AP field absent, not zero.
    assert math.isnan(dict(zip(engine.schema.names, extract_values(fields, mapping)))["feat_91"])
    fields["wlan.fixed.capabilities"] = "0xffff,0xffff"
    with pytest.raises(AnalysisError) as exc:
        extract_values(fields, mapping)
    assert exc.value.code == "ambiguous_field"


def test_old_tpc_margin_preserves_observed_reserved_byte(engine):
    mapping = feature_mapping(engine.schema)
    fields = dict.fromkeys(required_fields(mapping), "")
    fields.update({"wlan.fc.type_subtype": "0x0008", "wlan.tpcrep.reserved": "-1"})
    assert dict(zip(engine.schema.names, extract_values(fields, mapping)))["feat_138"] == -1
    fields["wlan.tpcrep.link_mrg"] = "7"
    with pytest.raises(AnalysisError): extract_values(fields, mapping)
    fields["wlan.tpcrep.link_mrg"] = ""
    fields["wlan.fc.type_subtype"] = "0x000d"
    with pytest.raises(AnalysisError): extract_values(fields, mapping)


@pytest.mark.parametrize("labeled,with_header", [(False, False), (True, False), (False, True), (True, True)])
def test_csv_chunks_actual_engine_parity(tmp_path, engine, labeled, with_header):
    columns = schema_document()["columns"][:155 if labeled else 154] if with_header else None
    path = csv_fixture(tmp_path / "contract.csv", 5, labeled=labeled, header=columns)
    config = AnalysisConfig(chunk_rows=2)
    run = FileAnalyzer(engine, config).run(path)
    blocks = consume(run)
    assert [len(block.inference.predictions) for block in blocks] == [2, 2, 1]
    direct = engine.predict_raw(pd.DataFrame([[str(index % 2) for index in range(154)]] * 5))
    assert [row.class_id for block in blocks for row in block.inference.predictions] == [row.class_id for row in direct.predictions]
    assert blocks[-1].source_rows[-1] == (6 if with_header else 5)
    assert blocks[-1].progress["fraction"] == 1.0
    assert run.summary["metrics"] is not None if labeled else run.summary["metrics"] is None
    assert not run.summary["independent_evaluation_performed"]
    json.dumps(run.summary, allow_nan=False)


def test_observation_summary_spans_chunks_without_changing_predictions(tmp_path, engine):
    """Sparse CONTRACT rows check warnings, not real traffic or model efficacy."""
    from desktop.presentation import present_analysis
    path = tmp_path / 'CONTRACT-observed-information.csv'
    rows = [['?'] * 75 for _ in range(4)]
    rows[1][0] = '64'
    rows[2][0:2] = ['64', '64']
    rows[3] = ['1'] * 75
    with path.open('w', newline='', encoding='utf-8') as output:
        writer = csv.writer(output)
        writer.writerow(engine.schema.names)
        writer.writerows(rows)
    before = artifact_checksums()
    run = FileAnalyzer(engine, AnalysisConfig(csv_layout='features', chunk_rows=1)).run(path)
    predictions = [p for block in consume(run) for p in block.inference.predictions]
    assert [p.available_features for p in predictions] == [0, 1, 2, 75]
    assert run.summary['input_information'] == {
        'single_value_samples': 1, 'minimum_observed_values': 0, 'maximum_observed_values': 75}
    assert run.summary['insufficient_samples'] == 1
    expected = engine.predict_features(pd.DataFrame(rows, columns=engine.schema.names))
    assert [p.class_probabilities for p in predictions] == [p.class_probabilities for p in expected.predictions]
    assert artifact_checksums() == before
    view = present_analysis({'status': 'complete', 'mode': 'offline', 'summary': run.summary})
    assert any('chỉ đọc được một thông tin' in item for item in view.notices)
    assert view.tone == 'warn'


def test_csv_byte_budget_prepared_order_and_insufficient(tmp_path, engine):
    path = csv_fixture(tmp_path / "missing.csv", 10, missing=True)
    chunks = list(iter_csv_chunks(path, engine.schema, AnalysisConfig(chunk_rows=100, chunk_bytes=1024)))
    assert max(len(block.frame) for block in chunks) <= 3
    run = FileAnalyzer(engine).run(path)
    consume(run)
    assert run.summary["insufficient_samples"] == 10
    assert sum(run.summary["class_counts"].values()) == 0
    prepared = tmp_path / "prepared.csv"
    names = list(reversed(engine.schema.names))
    with prepared.open("w", newline="", encoding="utf-8-sig") as output:
        writer = csv.writer(output)
        writer.writerow(names + ["class"])
        writer.writerow(["0x01"] * 75 + ["0"])
    run = FileAnalyzer(engine, AnalysisConfig(csv_layout="features")).run(prepared)
    result = consume(run)[0].inference
    expected = engine.predict_features(pd.DataFrame([[1] * 75], columns=engine.schema.names))
    assert result.predictions[0].class_probabilities == expected.predictions[0].class_probabilities
    assert run.summary["metrics"]["labeled_rows"] == 1


@pytest.mark.parametrize("case,code", [("width", "csv_width"), ("label", "unknown_label"),
    ("numeric", "incompatible_values"), ("blank", "empty_record"), ("unicode", "invalid_csv"),
    ("multiline", "invalid_csv"), ("line", "csv_line_limit"), ("wrong_schema", "csv_schema")])
def test_csv_errors_after_valid_chunk_no_published_partial(tmp_path, engine, case, code):
    path = csv_fixture(tmp_path / "bad.csv", 2, labeled=True)
    good = path.read_bytes().splitlines(keepends=True)
    row = ["1"] * 154 + ["normal"]
    if case == "width":
        row.pop(1)
    elif case == "label":
        row[-1] = "a_subattack_not_an_awid_cls_r_label"
    elif case == "numeric":
        row[7] = "ethernet_flow_feature"
    extra = (",".join(row) + "\n").encode()
    if case == "blank": extra = b"\n"
    if case == "unicode": extra = b"\xff\n"
    if case == "multiline": extra = b'"unterminated\n'
    if case == "line": extra = b"x" * 2048 + b"\n"
    if case == "wrong_schema": good, extra = [], b"1,2,3\n"
    path.write_bytes(b"".join(good) + extra)
    run = FileAnalyzer(engine, AnalysisConfig(chunk_rows=1, max_line_bytes=1024)).run(path)
    output = tmp_path / "result.csv"
    with pytest.raises(AnalysisError) as exc:
        export_csv(run, output)
    assert exc.value.code == code
    assert not output.exists()
    assert not list(tmp_path.glob(".sentinel-*.part"))
    assert run.summary["status"] == "failed"


def test_metrics_are_label_based_and_account_for_exclusions():
    # Minimal prediction holders test the aggregation contract only, not accuracy.
    class ContractPrediction:
        def __init__(self, label): self.class_id = label
    metrics = LabelMetrics()
    for expected, predicted in [(0, 0), (1, 0), (1, 1), (2, None), (None, 3)]:
        metrics.add(expected, ContractPrediction(predicted))
    report = metrics.to_dict()
    assert report["labeled_rows"] == 4 and report["evaluated_rows"] == 3
    assert report["excluded_insufficient_rows"] == 1
    assert report["accuracy"] == pytest.approx(2 / 3)
    assert report["evaluation_coverage"] == .75


@pytest.mark.parametrize("kind,endian", [("pcap", "<"), ("pcap", ">"), ("pcapng", "<"), ("pcapng", ">")])
def test_capture_structure_and_real_tshark_values(tmp_path, engine, tool, kind, endian):
    path = tmp_path / f"contract.{kind}"
    path.write_bytes(pcap_bytes(endian=endian) if kind == "pcap" else pcapng_bytes(endian=endian))
    info = inspect_capture(path, AnalysisConfig())
    assert info.packets == 5 and info.link_types == (127,)
    mapping = feature_mapping(engine.schema)
    records = list(tool.iter_fields(path, mapping))
    rows = [dict(zip(engine.schema.names, extract_values(fields, mapping))) for fields in records]
    assert rows[0]["feat_7"] == len(wifi_frames()[0])
    assert rows[0]["feat_13"] == 15 and rows[0]["feat_46"] == 1
    assert rows[0]["feat_47"] == 2412 and rows[0]["feat_60"] == -42
    assert rows[0]["feat_63"] == 8 and rows[0]["feat_107"] == 100
    assert rows[0]["feat_91"] == 131 and rows[0]["feat_94"] == 1
    assert rows[0]["feat_124"] == 73 and rows[0]["feat_137"] == -10
    assert rows[0]["feat_138"] == 7 and rows[0]["feat_125"] == 1
    assert rows[1]["feat_103"] == 10
    assert rows[2]["feat_116"] == 0x123
    assert rows[3]["feat_153"] == 8
    assert rows[4]["feat_83"] == 1
    assert math.isnan(rows[3]["feat_107"])
    run = FileAnalyzer(engine, AnalysisConfig(chunk_rows=2), tool=tool).run(path)
    blocks = consume(run)
    assert [len(block.inference.predictions) for block in blocks] == [2, 2, 1]
    assert run.summary["samples"] == run.summary["predicted_samples"] == 5
    assert run.summary["metrics"] is None
    assert not run.summary["live_capture_performed"]
    assert blocks[0].source_timestamps[0].startswith("1.")
    assert blocks[-1].progress["fraction"] == 1


def test_raw_wifi_missing_radio_and_simple_ng_multi_section(tmp_path, engine, tool):
    path = tmp_path / "raw.pcap"
    path.write_bytes(pcap_bytes(link=105, nanoseconds=True))
    run = FileAnalyzer(engine, tool=tool).run(path)
    consume(run)
    assert "Raw 802.11" in run.summary["compatibility"]["warnings"][-1]
    path = tmp_path / "multi.pcapng"
    path.write_bytes(pcapng_bytes(simple=True) + pcapng_bytes(endian=">"))
    assert inspect_capture(path, AnalysisConfig()).packets == 10
    consume(FileAnalyzer(engine, tool=tool).run(path))


@pytest.mark.parametrize("kind", ["pcap", "pcapng", "mixed"])
def test_ethernet_or_mixed_link_types_rejected(tmp_path, kind):
    path = tmp_path / "ethernet.pcap"
    path.write_bytes(pcap_bytes([b"\x00" * 64], link=1) if kind == "pcap" else pcapng_bytes(links=(1, 127) if kind == "mixed" else (1,)))
    with pytest.raises(AnalysisError) as exc:
        inspect_capture(path, AnalysisConfig())
    assert exc.value.code == "wrong_link_type"


@pytest.mark.parametrize("mutation", ["bad_magic", "short", "packet_data", "ng_trailer", "ng_interface", "empty"])
def test_corrupt_capture_metadata(tmp_path, mutation):
    data = pcap_bytes()
    if mutation == "bad_magic": data = b"BAD!" + data[4:]
    if mutation == "short": data = data[:10]
    if mutation == "packet_data": data = data[:-1]
    if mutation == "ng_trailer": data = pcapng_bytes()[:-4] + b"BAD!"
    if mutation == "ng_interface":
        data = pcapng_bytes(frames=[]) + ng_block(6, b"\x01\x00\x00\x00" + b"\x00" * 16)
    if mutation == "empty": data = pcap_bytes([])
    path = tmp_path / "bad.pcap"
    path.write_bytes(data)
    with pytest.raises(AnalysisError): inspect_capture(path, AnalysisConfig())


def test_real_malformed_frame_and_snaplen_truncation_fail(tmp_path, engine, tool):
    path = tmp_path / "malformed.pcap"
    path.write_bytes(pcap_bytes([b"\x00\x00\x08\x00\x00\x00\x00\x00\x80"]))
    run = FileAnalyzer(engine, tool=tool).run(path)
    with pytest.raises(AnalysisError): list(run.iter_chunks())
    assert run.summary["status"] == "failed"
    data = bytearray(pcap_bytes())
    data[36:40] = (len(wifi_frames()[0]) + 1).to_bytes(4, "little")
    path.write_bytes(data)
    run = FileAnalyzer(engine, tool=tool).run(path)
    with pytest.raises(AnalysisError) as exc: list(run.iter_chunks())
    assert exc.value.code == "truncated_frames"


def test_no_tool_fallback_and_probe_cache(engine, tool, monkeypatch, tmp_path):
    with pytest.raises(CaptureToolError) as exc: find_tshark(tmp_path / "not-installed.exe")
    assert exc.value.code == "missing_tshark"
    mapping = feature_mapping(engine.schema)
    assert tool.probe(mapping)["version"].startswith("5.0.")
    import backend.app.core.tshark as module
    monkeypatch.setattr(module, "process_lines", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("cached probe must not spawn")))
    assert tool.probe(mapping)["mapping_status"] == "verified_schema_and_field_types"


@pytest.mark.parametrize("scenario,code", [("version", "unsupported_tshark"), ("field", "field_mapping")])
def test_tool_version_and_field_gate(engine, monkeypatch, scenario, code):
    # Tool-output double verifies rejection only, never pretends a real PCAP works.
    import backend.app.core.tshark as module
    def lines(args, *unused):
        if "-v" in args:
            yield "TShark (Wireshark) " + ("4.6.0" if scenario == "version" else "5.0.0")
        else:
            yield "F\tWrong type\tframe.len\tFT_STRING"
    monkeypatch.setattr(module, "process_lines", lines)
    fake_tool = TShark(sys.executable)
    with pytest.raises(CaptureToolError) as exc: fake_tool.probe(feature_mapping(engine.schema))
    assert exc.value.code == code


@pytest.mark.parametrize("scenario", ["timeout", "stderr", "line", "early_close", "cancel"])
def test_subprocess_bounds_error_evidence_and_cleanup(scenario):
    # Python child is an explicit process-lifecycle double, not TShark/traffic.
    child_ids_before = {child.pid for child in psutil.Process().children()}
    # Only the timeout scenario benchmarks the idle deadline. Other scenarios
    # first need a Python child to start on Windows (cold starts/AV can exceed
    # 300 ms); their cancellation/output/cleanup contract is independent of it.
    config = AnalysisConfig(tool_idle_seconds=.3 if scenario == 'timeout' else 3,
                            tool_timeout_seconds=2 if scenario == 'timeout' else 5, max_line_bytes=1024)
    cancel = threading.Event()
    program = {
        "timeout": "import time;time.sleep(10)",
        "stderr": "import sys;sys.stderr.write('x'*100000+'EVIDENCE');sys.stderr.flush();sys.exit(7)",
        "line": "print('x'*2000)",
        "early_close": "import time;print('one',flush=True);time.sleep(10)",
        "cancel": "import time;print('one',flush=True);time.sleep(10)",
    }[scenario]
    lines = process_lines([sys.executable, "-B", "-u", "-c", program], config, cancel)
    if scenario == "early_close":
        assert next(lines) == "one"
        lines.close()
    elif scenario == "cancel":
        assert next(lines) == "one"
        cancel.set()
        with pytest.raises(AnalysisError) as exc: next(lines)
        assert exc.value.code == "cancelled"
    else:
        with pytest.raises(CaptureToolError) as exc: list(lines)
        assert exc.value.code == {"timeout": "tool_timeout", "stderr": "tool_failed", "line": "tool_output_limit"}[scenario]
        if scenario == "stderr":
            assert "EVIDENCE" in str(exc.value) and len(str(exc.value)) < 17000
    assert not {child.pid for child in psutil.Process().children()} - child_ids_before
    assert not [t for t in threading.enumerate() if t.name.startswith("tshark-")]


def test_cancel_close_changed_input_and_single_use(tmp_path, engine):
    path = csv_fixture(tmp_path / "contract.csv", 5)
    analyzer = FileAnalyzer(engine, AnalysisConfig(chunk_rows=1))
    run = analyzer.run(path)
    chunks = run.iter_chunks()
    next(chunks)
    chunks.close()
    assert run.summary["status"] == "incomplete"
    with pytest.raises(AnalysisError): list(run.iter_chunks())
    cancel = threading.Event()
    run = analyzer.run(path, cancel=cancel)
    chunks = run.iter_chunks()
    next(chunks)
    cancel.set()
    with pytest.raises(AnalysisError): next(chunks)
    assert run.summary["status"] == "cancelled"
    run = analyzer.run(path)
    chunks = run.iter_chunks()
    next(chunks)
    with path.open("ab") as output: output.write(b"0" * 20)
    with pytest.raises(AnalysisError): list(chunks)
    assert run.summary["status"] == "failed"


def test_deleted_input_reports_failure_instead_of_staying_running(tmp_path, engine):
    path = csv_fixture(tmp_path / "deleted.csv", 1)
    run = FileAnalyzer(engine).run(path)
    path.unlink()  # Only this test's explicitly constructed owned fixture.
    with pytest.raises(OSError): list(run.iter_chunks())
    assert run.summary["status"] == "failed"
    assert run.summary["finished_at_utc"]


def test_keyboard_interrupt_records_cancel_and_discards_export(tmp_path, engine, monkeypatch):
    # Inject a user-interrupt condition only; never a fabricated prediction.
    path = csv_fixture(tmp_path / "interrupt.csv", 1)
    run = FileAnalyzer(engine).run(path)
    def interrupt(*args, **kwargs): raise KeyboardInterrupt
    monkeypatch.setattr(engine, "predict_raw", interrupt)
    output = tmp_path / "interrupted.csv"
    with pytest.raises(KeyboardInterrupt): export_csv(run, output)
    assert run.summary["status"] == "cancelled"
    assert not output.exists() and not list(tmp_path.glob(".sentinel-*.part"))


def test_bounded_export_no_overwrite_and_quota_cleanup(tmp_path, engine):
    before = artifact_checksums()
    path = csv_fixture(tmp_path / "input.csv", 5, labeled=True)
    output = tmp_path / "result.csv"
    report = export_csv(FileAnalyzer(engine).run(path), output)
    assert report["export"]["bytes"] == output.stat().st_size
    with output.open(encoding="utf8", newline="") as source:
        rows = list(csv.DictReader(source))
    assert len(rows) == 5 and all(row["mode"] == "offline" for row in rows)
    assert rows[0]["source_row"] == "1" and rows[0]["expected_class_id"] == "0"
    assert json.loads(rows[0]["class_probabilities"])
    original = output.read_bytes()
    with pytest.raises(AnalysisError): export_csv(FileAnalyzer(engine).run(path), output)
    assert output.read_bytes() == original
    quota_output = tmp_path / "quota.csv"
    with pytest.raises(AnalysisError) as exc:
        export_csv(FileAnalyzer(engine, AnalysisConfig(max_report_bytes=1024)).run(path), quota_output)
    assert exc.value.code == "report_quota" and not quota_output.exists()
    assert not list(tmp_path.glob(".sentinel-*.part"))
    assert artifact_checksums() == before


@pytest.mark.parametrize("setting,value", [("chunk_rows", 0), ("chunk_bytes", MIB * 17), ("max_line_bytes", True),
    ("tool_idle_seconds", float("nan")), ("max_capture_bytes", 501 * MIB), ("csv_layout", "CIC")])
def test_resource_config_rejects_unbounded_or_invalid(setting, value):
    with pytest.raises(ValueError): AnalysisConfig(**{setting: value})


def test_row_size_input_and_report_directory_limits(tmp_path, engine, monkeypatch):
    path = csv_fixture(tmp_path / "contract.csv", 3)
    with pytest.raises(AnalysisError): FileAnalyzer(engine, AnalysisConfig(max_csv_bytes=1)).run(path)
    run = FileAnalyzer(engine, AnalysisConfig(max_rows=1)).run(path)
    with pytest.raises(AnalysisError) as exc: list(run.iter_chunks())
    assert exc.value.code == "row_limit"
    with pytest.raises(AnalysisError): FileAnalyzer(engine).run(tmp_path)
    import backend.app.core.analysis_export as module
    managed = tmp_path / "reports"
    managed.mkdir()
    (managed / "existing.csv").write_bytes(b"x" * 1024)
    monkeypatch.setattr(module, "REPORT_DIR", managed)
    with pytest.raises(AnalysisError) as exc:
        export_csv(FileAnalyzer(engine, AnalysisConfig(max_report_bytes=1024)).run(path), managed / "new.csv")
    assert exc.value.code == "report_quota"
    assert (managed / "existing.csv").stat().st_size == 1024


def test_cli_nontraining_entrypoint(tmp_path, engine):
    path = csv_fixture(tmp_path / "cli.csv", 1)
    output = tmp_path / "out.csv"
    result = subprocess.run([sys.executable, "-B", "scripts/analyze_file.py", str(path), "--output", str(output)],
                            capture_output=True, text=True, encoding="utf8", timeout=60, shell=False)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["status"] == "complete" and report["mode"] == "offline"
    assert report["samples"] == 1 and output.exists()


def test_user_provided_independent_pcap_pending():
    source = os.environ.get("WIFI_SENTINEL_TEST_PCAP")
    if not source:
        pytest.skip("No independent user PCAP/PCAPNG supplied; contract captures are not efficacy evidence")
    run = FileAnalyzer().run(source)
    for _ in run.iter_chunks(): pass
    assert run.summary["status"] == "complete"
