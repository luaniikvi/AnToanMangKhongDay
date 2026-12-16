#!/usr/bin/env python3
"""Score the 802.11 kit against the Wi-Fi detector, not the rule engine.

verify.py feeds NetworkAnalyzer directly, which is the right path for the
802.3 rules and the wrong path for Wi-Fi: mode="wireless" never calls
analyzer.feed(), it only counts statistics, and the LightGBM model scores
frames through CaptureSession -> InferenceEngine -> threat_policy. This script
reproduces that second path exactly, over a pcap written by dot11.py.

    python3 kit.py --wifi all                       # writes and scores every stimulus
    python3 dot11.py all --offline /tmp/dot11/x.pcap
    python3 verify_wifi.py /tmp/dot11
    python3 verify_wifi.py redteam/captures/dot11/deauth.pcap

A pcap is PASS when every frame reaches the expected label and the label
clears threat_policy (score >= 0.80, coverage >= 0.20, >= 3 samples). The
"normal" and "flooding under score floor" expectations invert that check.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from contextlib import closing
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pandas as pd                                             # noqa: E402
from backend.app.core import threat_policy                       # noqa: E402
from backend.app.core.analysis_types import AnalysisConfig      # noqa: E402
from backend.app.core.capture_file import inspect_capture       # noqa: E402
from backend.app.core.inference import get_inference_engine     # noqa: E402
from backend.app.core.multilayer import CaptureSession          # noqa: E402
from backend.app.core.pcap_analysis import iter_pcap_chunks     # noqa: E402
from backend.app.core.tshark import TShark                      # noqa: E402

EXPECTED = {
    "assoc":            "flooding",
    "reassoc":          "flooding",
    "beacon":           "flooding",
    "probe_response":   "flooding",
    "deauth":           "flooding",
    "disassoc":         "flooding",
    "broadcast_deauth": "flooding",
    "beacon_spoof":     "flooding",
    "assoc_rotating":   "flooding",
    "auth_request":     "normal",
    "assoc_response":   "below_floor",
}


def identify(pcap: Path) -> str:
    """Longest match wins: `assoc` is a substring of `assoc_response` and `assoc_rotating`."""
    stem = pcap.stem
    matches = [key for key in EXPECTED if key in stem]
    return max(matches, key=len) if matches else stem


def analyze(pcap: Path) -> dict:
    config, tool = AnalysisConfig(), TShark(config=AnalysisConfig())
    engine = get_inference_engine()
    info = inspect_capture(pcap, config, None)
    session = CaptureSession(mode="wireless")
    frames, stamps = [], []
    with closing(iter_pcap_chunks(pcap, engine.schema, config, tool, info, None, session=session)) as chunks:
        for chunk in chunks:
            frames.append(chunk.frame)
            stamps.extend(chunk.source_timestamps)
            session.flush()
        session.flush(final=True)
    if not frames:
        return {"frames": 0, "error": "no eligible 802.11 frames"}
    result = engine.predict_features(pd.concat(frames, ignore_index=True), mode="offline")
    predictions = result.predictions
    rows = [
        dict(source_row=index + 1, source_timestamp=stamp, timestamp=f"t{index}",
             class_id=p.class_id, predicted_label=p.predicted_label,
             prediction_score=p.prediction_score, status=p.status,
             feature_coverage=p.feature_coverage, available_features=p.available_features)
        for index, (p, stamp) in enumerate(zip(predictions, stamps))
    ]
    state = threat_policy.initial_state("pcap")
    changes = threat_policy.feed(state, rows)
    labels = Counter(p.predicted_label for p in predictions)
    scores = [p.prediction_score for p in predictions]
    return {
        "frames": len(predictions),
        "samples": len(frames),
        "labels": dict(labels),
        "statuses": dict(Counter(p.status for p in predictions)),
        "score_min": round(min(scores), 4),
        "score_max": round(max(scores), 4),
        "coverage": round(sum(p.feature_coverage for p in predictions) / len(predictions), 3),
        "alerts": [
            {"label": change["event"]["predicted_label"],
             "severity": change["event"]["policy_severity"],
             "samples": change["event"]["sample_count"],
             "mean_score": round(change["event"]["score_sum"] / change["event"]["sample_count"], 4)}
            for change in changes
        ],
        "counts": state["counts"],
    }


def verdict(result: dict, expect: str) -> str:
    if "error" in result:
        return f"FAIL ({result['error']})"
    labels = set(result["labels"])
    alerts = {alert["label"] for alert in result["alerts"]}
    if expect == "normal":
        return "PASS" if labels == {"normal"} and not alerts else f"FAIL (saw {sorted(labels)})"
    if expect == "below_floor":
        observed = result["score_max"] < threat_policy.MIN_SCORE
        return "PASS (labelled, no alert)" if observed else f"FAIL (score {result['score_max']} cleared the floor)"
    if labels != {expect}:
        return f"FAIL (labels {sorted(labels)})"
    return "PASS" if expect in alerts else f"FAIL (label reached, policy did not fire)"


def main(argv) -> int:
    parser = argparse.ArgumentParser(description="Score 802.11 stimulus against the Wi-Fi model path.")
    parser.add_argument("path", type=Path, help="a pcap, or a directory of *.pcap")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args(argv)

    if args.path.is_dir():
        pcaps = sorted(path for path in args.path.glob("*.pcap")
                       if any(name in path.stem for name in EXPECTED))
    else:
        pcaps = [args.path]
    if not pcaps:
        print(f"no matching pcaps in {args.path}", file=sys.stderr)
        return 2

    results, passed = [], 0
    for pcap in pcaps:
        name = identify(pcap)
        expected = EXPECTED.get(name)
        result = analyze(pcap)
        result.update(attack=name, pcap=str(pcap), expected=expected)
        if expected:
            result["verdict"] = verdict(result, expected)
            passed += result["verdict"].startswith("PASS")
        else:
            result["verdict"] = "UNKNOWN (no expectation for this pcap)"
        print(f"{name:18} {result['frames']:>3} frames  {result['labels']}  "
              f"score={result.get('score_min')}..{result.get('score_max')} cov={result.get('coverage')}  "
              f"{result['verdict']}")
        results.append(result)

    report = {"results": results, "passed": passed, "total": len(results)}
    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, indent=2))
    print(f"\n{passed}/{len(results)} passed" + (f" -> {args.report}" if args.report else ""))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
