"""Open WiFi Sentinel AI as a native desktop tool, without a browser."""

import argparse
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-dir', type=Path, default=ROOT / 'runtime')
    parser.add_argument('--port', type=int, default=0, help='Private loopback port; 0 chooses an available port')
    parser.add_argument('--tshark', type=Path)
    parser.add_argument('--no-browser', action='store_true', help='Compatibility option; the desktop never opens a browser')
    args = parser.parse_args()
    temp = ROOT / 'work/server-temp'
    temp.mkdir(parents=True, exist_ok=True)
    os.environ['TEMP'] = os.environ['TMP'] = str(temp)
    os.environ['TMPDIR'] = str(temp)
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    os.environ['PIP_CACHE_DIR'] = str(ROOT / 'work/pip-cache')
    for key in ('OMP_NUM_THREADS', 'OPENBLAS_NUM_THREADS', 'MKL_NUM_THREADS', 'NUMEXPR_NUM_THREADS'):
        os.environ[key] = '2'
    logging.basicConfig(level=logging.INFO, handlers=[RotatingFileHandler(
        temp / 'desktop.log', maxBytes=262144, backupCount=1, encoding='utf-8')],
        format='%(asctime)s %(levelname)s %(name)s: %(message)s')
    from desktop.qt_app import run
    run(args.runtime_dir, port=args.port, tshark=args.tshark)


if __name__ == '__main__':
    main()
