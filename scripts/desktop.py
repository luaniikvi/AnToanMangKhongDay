"""Open WiFi Sentinel AI as a native desktop tool, without a browser."""

import argparse
import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

ROOT = Path(sys._MEIPASS) if hasattr(sys, "_MEIPASS") else Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime-dir", type=Path, default=ROOT / "runtime")
    parser.add_argument(
        "--port", type=int, default=0, help="Private loopback port; 0 chooses an available port"
    )
    parser.add_argument("--tshark", type=Path)
    parser.add_argument(
        "--no-browser", action="store_true", help="Compatibility option; the desktop never opens a browser"
    )
    args = parser.parse_args()
    from backend.app.server_config import prepare_environment

    temp = prepare_environment()
    logging.basicConfig(
        level=logging.INFO,
        handlers=[RotatingFileHandler(temp / "desktop.log", maxBytes=262144, backupCount=1, encoding="utf-8")],
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    from desktop.qt_app import run

    run(args.runtime_dir, port=args.port, tshark=args.tshark)


if __name__ == "__main__":
    if getattr(sys, "frozen", False):
        import multiprocessing

        multiprocessing.freeze_support()
    main()
