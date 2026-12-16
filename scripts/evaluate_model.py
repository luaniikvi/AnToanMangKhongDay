"""Reproduce the held-out evaluation from the command line.

    .\\.venv\\Scripts\\python.exe -B scripts\\evaluate_model.py
    .\\.venv\\Scripts\\python.exe -B scripts\\evaluate_model.py --sample 0 --out work\\evaluation.json

The report is written to work/ by default and never overwrites a source file.
Nothing is trained, downloaded or captured here.
"""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sample", type=int, default=120_000,
                        help="Rows drawn from the held-out split; 0 uses all of it (default 120000)")
    parser.add_argument("--seed", type=int, default=4242)
    parser.add_argument("--out", type=Path, default=ROOT / "work" / "evaluation.json")
    args = parser.parse_args()

    from backend.app.core.evaluation import run_evaluation
    from backend.app.core.inference import get_inference_engine

    engine = get_inference_engine().load()
    info = engine.model_info()
    print(f"Model      : {info['algorithm']} ({info['checksums']['wifi_ids_lgbm.pkl'][:16]}…)")
    print(f"Features   : {info['schema']['count']}")
    sample = args.sample if args.sample > 0 else None
    report = run_evaluation(engine, sample=sample, seed=args.seed)

    print(f"Held-out   : {report['sample_rows']:,} rows (seed {report['seed']})")
    print(f"Accuracy   : {report['accuracy']:.4%}")
    print(f"Macro F1   : {report['macro_f1']:.4%}   Weighted F1: {report['weighted_f1']:.4%}")
    print(f"Balanced   : {report['balanced_accuracy']:.4%}")
    print(f"ECE        : {report['calibration']['expected_calibration_error']:.4f}")
    print("\nPer class  : precision / recall / F1 / support")
    for row in report["per_class"]:
        print(f"  {row['label']:<14}{row['precision']:.3f} / {row['recall']:.3f} / "
              f"{row['f1']:.3f} / {row['support']:,}")
    print("\nThreshold sweep (anomaly = not Normal and score >= threshold)")
    for row in report["threshold_sweep"]:
        print(f"  {row['threshold']:.2f}  prec={row['precision']:.3f} rec={row['recall']:.3f} "
              f"FP={row['false_positive']:,} FPR={row['false_positive_rate']:.3%}")
    print("\nRobustness (random values blanked, mimicking incomplete captures)")
    for row in report["robustness"]:
        print(f"  masked={row['masked_fraction']:.0%} coverage={row['mean_coverage']:.1%} "
              f"acc={row['accuracy']:.3%}")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nReport written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
