"""Start the local API and SOC dashboard with one worker, without reload."""

import argparse
import os
from pathlib import Path
import sys
import threading

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--runtime-dir", type=Path, default=ROOT / "runtime")
    parser.add_argument("--tshark", type=Path)
    parser.add_argument('--open-browser',dest='open_browser',action='store_true',help='Open the local dashboard after this server starts')
    parser.add_argument('--no-browser',dest='open_browser',action='store_false',help='Run without opening a browser (automation/headless testing)')
    parser.set_defaults(open_browser=False)
    args = parser.parse_args()
    task_temp = ROOT / "work" / "server-temp"
    task_temp.mkdir(parents=True, exist_ok=True)
    for key in ("TEMP", "TMP"): os.environ[key] = str(task_temp)
    for key in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "NUMEXPR_NUM_THREADS"): os.environ[key] = "2"
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    os.environ["PIP_CACHE_DIR"] = str(ROOT / "work" / "pip-cache")
    import uvicorn
    from backend.app.main import create_app
    from backend.app.server_config import ServerConfig
    config = ServerConfig(runtime_dir=args.runtime_dir, port=args.port, tshark_path=args.tshark)
    server = uvicorn.Server(uvicorn.Config(create_app(config), host="127.0.0.1", port=config.port, workers=1, reload=False,
                loop="asyncio", http="h11", ws="websockets-sansio", ws_max_size=4096,
                ws_max_queue=8, ws_per_message_deflate=False, limit_concurrency=32,
                timeout_keep_alive=5, timeout_graceful_shutdown=15, proxy_headers=False,
                access_log=False, log_level="info"))
    stopped = threading.Event()
    def open_after_ready():
        import webbrowser
        for _ in range(600):
            if stopped.wait(.05): return
            if server.started:
                if not server.should_exit: webbrowser.open(f'http://127.0.0.1:{config.port}/')
                return
    opener = threading.Thread(target=open_after_ready,name='dashboard-opener',daemon=True) if args.open_browser else None
    if opener: opener.start()
    try: server.run()
    except KeyboardInterrupt:
        # Uvicorn owns signal handling and lifespan cleanup; Python 3.13 can
        # re-raise the handled Ctrl+C after shutdown. This is a normal exit.
        print('Server stopped by Ctrl+C.')
    finally:
        stopped.set()
        if opener: opener.join(timeout=2)


if __name__ == "__main__":
    main()
