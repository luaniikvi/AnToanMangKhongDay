"""Start the local API and SOC dashboard with one worker, without reload."""

import argparse
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--runtime-dir", type=Path, default=ROOT / "runtime")
    parser.add_argument("--tshark", type=Path)
    parser.add_argument(
        "--open-browser",
        dest="open_browser",
        action="store_true",
        help="Open the local dashboard after this server starts",
    )
    parser.add_argument(
        "--no-browser",
        dest="open_browser",
        action="store_false",
        help="Run without opening a browser (automation/headless testing)",
    )
    parser.set_defaults(open_browser=False)
    args = parser.parse_args()
    from backend.app.server_config import ServerConfig, prepare_environment

    prepare_environment()
    from backend.app.main import create_app

    config = ServerConfig(runtime_dir=args.runtime_dir, port=args.port, tshark_path=args.tshark)
    server = config.build_server(create_app(config))
    stopped = threading.Event()

    def open_after_ready():
        import webbrowser

        for _ in range(600):
            if stopped.wait(0.05):
                return
            if server.started:
                if not server.should_exit:
                    webbrowser.open(f"http://127.0.0.1:{config.port}/")
                return

    opener = (
        threading.Thread(target=open_after_ready, name="dashboard-opener", daemon=True)
        if args.open_browser
        else None
    )
    if opener:
        opener.start()
    try:
        server.run()
    except KeyboardInterrupt:
        # Uvicorn owns signal handling and lifespan cleanup; Python 3.13 can
        # re-raise the handled Ctrl+C after shutdown. This is a normal exit.
        print("Server stopped by Ctrl+C.")
    finally:
        stopped.set()
        if opener:
            opener.join(timeout=2)


if __name__ == "__main__":
    main()
