"""Evaluate supplied AWID 2 CSV or inspect/predict a genuine 802.11 capture.

No training, downloading or artifact writes. A declaration of independence is
recorded as a user claim, never inferred from a filename or a high score.
"""

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def binary_metrics(metrics):
    if not metrics or not metrics['evaluated_rows']:
        return None
    matrix = metrics['confusion_matrix_true_rows_predicted_columns']
    normal = sum(matrix[0])
    attacks = sum(sum(row) for row in matrix[1:])
    false_alarms = sum(matrix[0][1:])
    misses = sum(row[0] for row in matrix[1:])
    return {'normal_evaluated':normal, 'attack_evaluated':attacks,
            'normal_predicted_attack':false_alarms, 'attack_predicted_normal':misses,
            'false_alarm_rate':false_alarms/normal if normal else None,
            'miss_rate':misses/attacks if attacks else None,
            'scope':'Evaluated rows only; excluded insufficient rows and four-class confusion matrix must also be reviewed.'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', nargs='?', type=Path, default=ROOT/'data'/'AWID-CLS-R-Tst.csv')
    parser.add_argument('--scope', choices=['awid-test','user-declared-independent','contract'], default='awid-test')
    parser.add_argument('--provenance', default='', help='Origin, collection dates/network, labeling method and training-overlap check')
    parser.add_argument('--chunk-rows', type=int, default=512)
    parser.add_argument('--tshark', type=Path)
    parser.add_argument('--output', type=Path, help='New JSON file; existing files are never overwritten')
    args = parser.parse_args(argv)
    if args.scope=='user-declared-independent' and not args.provenance.strip():
        parser.error('--provenance is required for a declaration of independent data')
    task_temp = ROOT/'work'/'evaluation-temp'
    task_temp.mkdir(parents=True, exist_ok=True)
    os.environ.update(TEMP=str(task_temp), TMP=str(task_temp), PYTHONDONTWRITEBYTECODE='1')
    for key in ('OMP_NUM_THREADS','OPENBLAS_NUM_THREADS','MKL_NUM_THREADS','NUMEXPR_NUM_THREADS'):
        os.environ[key]='2'
    from backend.app.core.inference import artifact_checksums
    before = artifact_checksums()
    report = {'timestamp_utc':datetime.now(timezone.utc).isoformat(timespec='seconds'),
              'scope':args.scope, 'provenance_declaration':args.provenance,
              'independence_verified':False, 'source':str(args.input),
              'training_performed':False, 'live_capture_performed':False,
              'limitations':['AWID Test is dataset testing, not independent traffic.',
                             'User-declared independence needs provenance/overlap review.',
                             'PCAP has no embedded class labels: metrics require a separately verified labeled AWID CSV.',
                             'Scores are uncalibrated; compatible structure does not establish deployment efficacy.']}
    code = 0
    try:
        if not args.input.is_file():
            report.update(status='not_run', reason='input_unavailable', metrics=None)
            code = 2
        else:
            from backend.app.core.analysis_types import AnalysisConfig
            from backend.app.core.file_analysis import FileAnalyzer
            run = FileAnalyzer(config=AnalysisConfig(chunk_rows=args.chunk_rows), tshark_path=args.tshark).run(args.input)
            for _ in run.iter_chunks():
                pass  # One chunk at a time; never retain the complete input or predictions.
            summary = run.summary
            metrics = summary['metrics']
            report.update(status='evaluated' if metrics and metrics['evaluated_rows'] else 'analyzed_without_evaluable_labels',
                          analysis=summary, metrics=metrics, binary_detection=binary_metrics(metrics))
            report['efficacy_evidence'] = ('contract_only_no_efficacy_claim' if args.scope=='contract' else
                                          'dataset_only' if args.scope=='awid-test' else 'requires_independence_review')
    except (OSError, ValueError, RuntimeError) as exc:
        report.update(status='failed', error={'code':getattr(exc,'code','evaluation_failed'),'message':str(exc)}, metrics=None)
        code = 2
    finally:
        after = artifact_checksums()
        report.update(artifact_sha256_before=before, artifact_sha256_after=after, artifacts_unchanged=before==after)
        if before != after:
            report.update(status='failed', reason='artifact_integrity_changed')
            code = 2
    encoded = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)+'\n'
    if args.output:
        try:
            with args.output.open('x', encoding='utf8') as destination:
                destination.write(encoded)
        except OSError as exc:
            print(f'Cannot create output without overwriting: {exc}', file=sys.stderr)
            return 2
    print(encoded, end='')
    return code


if __name__=='__main__':
    raise SystemExit(main())
